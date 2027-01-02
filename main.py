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
import hashlib as _hl_boot, hmac as _hmac_boot, secrets as _sec_boot
if not _secret_key or len(_secret_key) < 32:
    _seed = (_secret_key + '|' + _database_url + '|' + os.environ.get('BREVO_API_KEY', '') + '|psh_diet_v1_auth').encode('utf-8')
    _secret_key = _hl_boot.sha256(_seed).hexdigest()
app.secret_key = _secret_key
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
    if request.path in {'/api/auth/register', '/api/auth/login', '/api/auth/logout'} and request.method == 'POST':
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

def _call_grok_api(prompt, img=None):
    import urllib.request
    key = (os.environ.get('GROK_API_KEY') or os.environ.get('GROQ_API_KEY') or '').strip()
    if not key:
        raise ValueError('GROK_API_KEY is not configured.')

    is_groq = key.startswith('gsk_')
    default_url = (
        'https://api.groq.com/openai/v1/chat/completions'
        if is_groq else
        'https://api.x.ai/v1/chat/completions'
    )
    api_url = os.environ.get('GROK_API_URL', default_url).strip() or default_url

    if img is not None:
        default_model = 'meta-llama/llama-4-scout-17b-16e-instruct' if is_groq else 'grok-2-vision-1212'
        model = os.environ.get('GROK_VISION_MODEL', default_model).strip() or default_model
        buf = BytesIO()
        img.save(buf, format='JPEG', quality=82)
        b64_img = base64.b64encode(buf.getvalue()).decode('ascii')
        user_content = [
            {'type': 'text', 'text': prompt},
            {'type': 'image_url', 'image_url': {'url': f'data:image/jpeg;base64,{b64_img}'}},
        ]
    else:
        default_model = 'openai/gpt-oss-20b' if is_groq else 'grok-3-mini'
        model = os.environ.get('GROK_MODEL', default_model).strip() or default_model
        user_content = prompt

    payload = {
        'model': model,
        'messages': [{'role': 'user', 'content': user_content}],
        'temperature': 0.2,
    }
    req = urllib.request.Request(
        api_url,
        data=json.dumps(payload).encode('utf-8'),
        headers={
            'Content-Type': 'application/json',
            'Authorization': f'Bearer {key}',
            'User-Agent': 'PSHDiet/1.0',
        },
        method='POST',
    )
    with urllib.request.urlopen(req, timeout=25) as resp:
        raw_body = resp.read().decode('utf-8', errors='replace')
    parsed = json.loads(raw_body)
    text = (parsed.get('choices') or [{}])[0].get('message', {}).get('content', '')
    if not text or not str(text).strip():
        raise ValueError('Grok API returned an empty response.')
    return str(text).strip()

def _parse_json_text(raw):
    if not raw or not str(raw).strip():
        raise ValueError('AI returned an empty response.')
    raw = str(raw).strip()
    if raw.startswith('```'):
        raw = raw.split('\n', 1)[-1]
        if raw.endswith('```'):
            raw = raw[:-3]
    raw = raw.strip()
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        start, end = raw.find('{'), raw.rfind('}')
        if start >= 0 and end > start:
            return json.loads(raw[start:end + 1])
        raise ValueError('AI response was not valid JSON.')

def call_ai_text(prompt, img=None):
    """Try Gemini first; automatically fall back to Grok/Groq if Gemini fails or is unconfigured."""
    errors = []
    if (os.environ.get('GEMINI_API_KEY') or '').strip():
        try:
            contents = [img, prompt] if img is not None else prompt
            resp = get_client().models.generate_content(model=AI_MODEL, contents=contents)
            text = getattr(resp, 'text', None)
            if text and str(text).strip():
                return str(text).strip()
            raise ValueError('Gemini returned an empty response.')
        except Exception as exc:
            errors.append(f'Gemini: {exc}')
            app.logger.warning('Gemini failed, falling back to Grok/Groq: %s', exc)
    else:
        errors.append('Gemini: GEMINI_API_KEY not set')

    if (os.environ.get('GROK_API_KEY') or os.environ.get('GROQ_API_KEY') or '').strip():
        try:
            return _call_grok_api(prompt, img=img)
        except Exception as exc:
            errors.append(f'Grok: {exc}')
            app.logger.warning('Grok/Groq fallback failed: %s', exc)
    else:
        errors.append('Grok: GROK_API_KEY not set')

    raise RuntimeError('All AI providers failed: ' + ' | '.join(errors))

def call_ai_json(prompt, img=None):
    """Try Gemini JSON first; if Gemini errors OR returns invalid JSON, automatically retry with Grok/Groq."""
    errors = []
    if (os.environ.get('GEMINI_API_KEY') or '').strip():
        try:
            contents = [img, prompt] if img is not None else prompt
            resp = get_client().models.generate_content(model=AI_MODEL, contents=contents)
            return parse_ai_json(resp)
        except Exception as exc:
            errors.append(f'Gemini: {exc}')
            app.logger.warning('Gemini JSON failed, falling back to Grok/Groq: %s', exc)
    else:
        errors.append('Gemini: GEMINI_API_KEY not set')

    if (os.environ.get('GROK_API_KEY') or os.environ.get('GROQ_API_KEY') or '').strip():
        try:
            raw = _call_grok_api(prompt, img=img)
            return _parse_json_text(raw)
        except Exception as exc:
            errors.append(f'Grok: {exc}')
            app.logger.warning('Grok/Groq JSON fallback failed: %s', exc)
    else:
        errors.append('Grok: GROK_API_KEY not set')

    raise RuntimeError('All AI providers failed: ' + ' | '.join(errors))

@app.before_request
def allow_apk_cors_preflight():
    if request.method == 'OPTIONS' and request.path in {'/scan_food', '/parse_text_food', '/coach_chat', '/api/feedback', '/api/ai_quota', '/api/device_sync', '/api/session_claim'}:
        if request.headers.get('Origin') == 'https://appassets.androidplatform.net':
            resp = make_response('', 204)
            resp.headers['Access-Control-Allow-Origin'] = 'https://appassets.androidplatform.net'
            resp.headers['Access-Control-Allow-Methods'] = 'POST, OPTIONS'
            resp.headers['Access-Control-Allow-Headers'] = 'Content-Type, X-PSH-Device-Id, X-PSH-Session-Id'
            resp.headers['Access-Control-Max-Age'] = '86400'
            resp.headers['Vary'] = 'Origin'
            return resp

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
    if request.headers.get('Origin') == 'https://appassets.androidplatform.net' and request.path in {'/scan_food', '/parse_text_food', '/coach_chat', '/api/feedback', '/api/ai_quota', '/api/device_sync', '/api/session_claim'}:
        response.headers['Access-Control-Allow-Origin'] = 'https://appassets.androidplatform.net'
        response.headers['Vary'] = 'Origin'
    if request.path in {'/scan_food', '/parse_text_food', '/coach_chat', '/api/feedback', '/api/ai_quota', '/api/device_sync', '/api/session_claim'}:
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
    <link rel="icon" type="image/png" sizes="192x192" href="/icon-192.png">
    <link rel="apple-touch-icon" href="/icon-192.png">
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

        /* =========================================================
           PSH DIET — FIRST-VISIT WELCOME EXPERIENCE (SCOPED)
           ========================================================= */
        body.psh-welcome-open {
            overflow: hidden;
            overscroll-behavior: none;
        }
        #pshWelcomeOverlay {
            position: fixed;
            inset: 0;
            z-index: 900;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            background: #09090b;
            color: #fafafa;
            overflow-y: auto;
            overflow-x: hidden;
            -webkit-overflow-scrolling: touch;
            padding: max(1rem, env(safe-area-inset-top)) 1.1rem max(1.25rem, env(safe-area-inset-bottom));
            opacity: 1;
            transform: scale(1);
            transform-origin: center center;
            transition: opacity 0.38s cubic-bezier(0.22, 1, 0.36, 1), transform 0.38s cubic-bezier(0.22, 1, 0.36, 1);
            will-change: opacity, transform;
        }
        #pshWelcomeOverlay.psh-welcome-hidden {
            display: none !important;
        }
        #pshWelcomeOverlay.psh-welcome-leaving {
            opacity: 0;
            transform: scale(0.965);
            pointer-events: none;
        }

        /* Ambient background effects */
        .psh-welcome-bg {
            position: fixed;
            inset: 0;
            pointer-events: none;
            overflow: hidden;
            z-index: 0;
        }
        .psh-welcome-glow-top {
            position: absolute;
            top: -18%;
            left: 50%;
            transform: translateX(-50%);
            width: min(680px, 140vw);
            height: 460px;
            background: radial-gradient(ellipse at center, rgba(239, 68, 68, 0.24) 0%, rgba(185, 28, 28, 0.08) 42%, transparent 72%);
            filter: blur(28px);
        }
        .psh-welcome-glow-bottom {
            position: absolute;
            bottom: -22%;
            right: -12%;
            width: min(460px, 95vw);
            height: 360px;
            background: radial-gradient(circle at center, rgba(220, 38, 38, 0.14) 0%, transparent 70%);
            filter: blur(36px);
        }
        .psh-welcome-grid-bg {
            position: absolute;
            inset: 0;
            background-image:
                linear-gradient(rgba(255, 255, 255, 0.025) 1px, transparent 1px),
                linear-gradient(90deg, rgba(255, 255, 255, 0.025) 1px, transparent 1px);
            background-size: 36px 36px;
            mask-image: radial-gradient(ellipse 80% 70% at 50% 35%, #000 35%, transparent 100%);
            -webkit-mask-image: radial-gradient(ellipse 80% 70% at 50% 35%, #000 35%, transparent 100%);
        }

        /* Main centered shell */
        .psh-welcome-shell {
            position: relative;
            z-index: 1;
            width: 100%;
            max-width: 480px;
            min-height: min(100%, 700px);
            margin: auto;
            display: flex;
            flex-direction: column;
            justify-content: space-between;
            gap: 1.25rem;
            padding: 0.25rem 0;
        }

        /* Top bar */
        .psh-welcome-topbar {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 0.75rem;
            animation: pshWelcomeFadeUp 0.55s cubic-bezier(0.22, 1, 0.36, 1) both;
        }
        .psh-welcome-brand {
            display: inline-flex;
            align-items: center;
            gap: 0.65rem;
            text-decoration: none;
            color: #fafafa;
        }
        .psh-welcome-logo-mark {
            width: 40px;
            height: 40px;
            border-radius: 12px;
            background: linear-gradient(135deg, #ef4444 0%, #b91c1c 100%);
            display: inline-flex;
            align-items: center;
            justify-content: center;
            box-shadow: 0 8px 24px rgba(239, 68, 68, 0.35), inset 0 1px 0 rgba(255, 255, 255, 0.25);
            flex-shrink: 0;
        }
        .psh-welcome-brand-text {
            display: flex;
            flex-direction: column;
            line-height: 1.1;
        }
        .psh-welcome-brand-name {
            font-size: 1.05rem;
            font-weight: 900;
            letter-spacing: -0.02em;
            color: #fafafa;
            display: inline-flex;
            align-items: center;
            gap: 0.35rem;
        }
        .psh-welcome-brand-name span {
            color: #ef4444;
        }
        .psh-welcome-brand-sub {
            font-size: 0.64rem;
            font-weight: 700;
            letter-spacing: 0.1em;
            text-transform: uppercase;
            color: #a1a1aa;
            margin-top: 2px;
        }
        .psh-welcome-skip-btn {
            background: rgba(255, 255, 255, 0.05);
            border: 1px solid rgba(255, 255, 255, 0.12);
            color: #d4d4d8;
            font-size: 0.8rem;
            font-weight: 700;
            padding: 0.44rem 0.9rem;
            border-radius: 999px;
            cursor: pointer;
            transition: background 0.2s ease, border-color 0.2s ease, color 0.2s ease, transform 0.15s ease;
        }
        .psh-welcome-skip-btn:hover {
            background: rgba(255, 255, 255, 0.1);
            border-color: rgba(255, 255, 255, 0.22);
            color: #fff;
        }
        .psh-welcome-skip-btn:active {
            transform: scale(0.96);
        }

        /* Hero section */
        .psh-welcome-hero {
            text-align: center;
            padding: 0.35rem 0.2rem 0.1rem;
            animation: pshWelcomeFadeUp 0.62s 0.06s cubic-bezier(0.22, 1, 0.36, 1) both;
        }
        .psh-welcome-eyebrow {
            display: inline-flex;
            align-items: center;
            gap: 0.45rem;
            padding: 0.34rem 0.82rem;
            border-radius: 999px;
            background: rgba(239, 68, 68, 0.12);
            border: 1px solid rgba(239, 68, 68, 0.32);
            color: #fca5a5;
            font-size: 0.69rem;
            font-weight: 800;
            letter-spacing: 0.08em;
            text-transform: uppercase;
            margin-bottom: 1rem;
        }
        .psh-welcome-eyebrow-dot {
            width: 6px;
            height: 6px;
            border-radius: 50%;
            background: #ef4444;
            box-shadow: 0 0 10px rgba(239, 68, 68, 0.9);
            animation: pshWelcomePulse 2s ease-in-out infinite;
        }
        .psh-welcome-title {
            font-size: clamp(1.9rem, 7.2vw, 2.55rem);
            font-weight: 900;
            line-height: 1.07;
            letter-spacing: -0.035em;
            color: #fafafa;
            margin-bottom: 0.85rem;
        }
        .psh-welcome-title-accent {
            background: linear-gradient(135deg, #ffffff 0%, #fca5a5 38%, #ef4444 100%);
            -webkit-background-clip: text;
            background-clip: text;
            color: transparent;
        }
        .psh-welcome-desc {
            max-width: 390px;
            margin: 0 auto;
            font-size: 0.94rem;
            line-height: 1.55;
            color: #a1a1aa;
            font-weight: 500;
        }
        .psh-welcome-desc strong {
            color: #e4e4e7;
            font-weight: 700;
        }

        /* Features 2x2 grid */
        .psh-welcome-features {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 0.7rem;
            margin-top: 0.15rem;
        }
        .psh-welcome-feat {
            position: relative;
            background: linear-gradient(180deg, rgba(24, 24, 29, 0.92) 0%, rgba(17, 17, 21, 0.92) 100%);
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 18px;
            padding: 0.95rem 0.9rem;
            display: flex;
            flex-direction: column;
            gap: 0.55rem;
            box-shadow: 0 12px 30px rgba(0, 0, 0, 0.28), inset 0 1px 0 rgba(255, 255, 255, 0.04);
            transition: border-color 0.22s ease, transform 0.22s ease, background 0.22s ease;
            animation: pshWelcomeFadeUp 0.6s cubic-bezier(0.22, 1, 0.36, 1) both;
        }
        .psh-welcome-feat:nth-child(1) { animation-delay: 0.12s; }
        .psh-welcome-feat:nth-child(2) { animation-delay: 0.18s; }
        .psh-welcome-feat:nth-child(3) { animation-delay: 0.24s; }
        .psh-welcome-feat:nth-child(4) { animation-delay: 0.30s; }
        .psh-welcome-feat:hover {
            border-color: rgba(239, 68, 68, 0.38);
            transform: translateY(-2px);
        }
        .psh-welcome-feat-icon {
            width: 38px;
            height: 38px;
            border-radius: 11px;
            background: rgba(239, 68, 68, 0.13);
            border: 1px solid rgba(239, 68, 68, 0.26);
            color: #f87171;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
        }
        .psh-welcome-feat-title {
            font-size: 0.88rem;
            font-weight: 800;
            letter-spacing: -0.01em;
            color: #fafafa;
            line-height: 1.2;
        }
        .psh-welcome-feat-desc {
            font-size: 0.76rem;
            line-height: 1.42;
            color: #a1a1aa;
            font-weight: 500;
        }

        /* CTA section */
        .psh-welcome-cta-wrap {
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 0.7rem;
            padding-top: 0.2rem;
            animation: pshWelcomeFadeUp 0.62s 0.34s cubic-bezier(0.22, 1, 0.36, 1) both;
        }
        .psh-welcome-cta-btn {
            width: 100%;
            min-height: 54px;
            padding: 0.95rem 1.4rem;
            border: none;
            border-radius: 16px;
            background: linear-gradient(135deg, #ef4444 0%, #dc2626 55%, #b91c1c 100%);
            color: #ffffff;
            font-size: 1rem;
            font-weight: 800;
            letter-spacing: -0.01em;
            cursor: pointer;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 0.55rem;
            box-shadow: 0 12px 32px rgba(239, 68, 68, 0.38), inset 0 1px 0 rgba(255, 255, 255, 0.24);
            transition: transform 0.16s ease, box-shadow 0.2s ease, filter 0.2s ease;
        }
        .psh-welcome-cta-btn:hover {
            filter: brightness(1.06);
            box-shadow: 0 16px 38px rgba(239, 68, 68, 0.46), inset 0 1px 0 rgba(255, 255, 255, 0.28);
        }
        .psh-welcome-cta-btn:active {
            transform: scale(0.98);
        }
        .psh-welcome-cta-arrow {
            display: inline-flex;
            transition: transform 0.2s ease;
        }
        .psh-welcome-cta-btn:hover .psh-welcome-cta-arrow {
            transform: translateX(3px);
        }
        .psh-welcome-foot {
            font-size: 0.71rem;
            color: #71717a;
            text-align: center;
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 0.45rem;
            margin-top: 0.1rem;
        }
        .psh-welcome-foot strong {
            color: #a1a1aa;
            font-weight: 700;
        }

        @keyframes pshWelcomeFadeUp {
            from {
                opacity: 0;
                transform: translateY(14px);
            }
            to {
                opacity: 1;
                transform: translateY(0);
            }
        }
        @keyframes pshWelcomePulse {
            0%, 100% { opacity: 1; transform: scale(1); }
            50% { opacity: 0.45; transform: scale(0.85); }
        }

        @media (min-width: 720px) {
            #pshWelcomeOverlay {
                padding: 2rem;
            }
            .psh-welcome-shell {
                max-width: 560px;
                min-height: auto;
                background: rgba(14, 14, 18, 0.72);
                backdrop-filter: blur(18px);
                -webkit-backdrop-filter: blur(18px);
                border: 1px solid rgba(255, 255, 255, 0.08);
                border-radius: 28px;
                padding: 1.75rem 1.85rem 1.65rem;
                gap: 1.55rem;
                box-shadow: 0 28px 80px rgba(0, 0, 0, 0.65), inset 0 1px 0 rgba(255, 255, 255, 0.06);
            }
            .psh-welcome-features {
                gap: 0.85rem;
            }
            .psh-welcome-feat {
                padding: 1.05rem 1rem;
            }
        }
        @media (max-width: 350px) {
            .psh-welcome-features {
                grid-template-columns: 1fr;
            }
        }
        @media (prefers-reduced-motion: reduce) {
            #pshWelcomeOverlay,
            .psh-welcome-topbar,
            .psh-welcome-hero,
            .psh-welcome-feat,
            .psh-welcome-cta-wrap,
            .psh-welcome-eyebrow-dot {
                animation: none !important;
                transition: none !important;
            }
        }

        /* =========================================================
           PSH DIET — PREMIUM TRANSFORMATION SETUP REDESIGN (SCOPED)
           ========================================================= */
        #setupScreen {
            background: #09090b;
            padding: max(1.1rem, env(safe-area-inset-top)) 1rem max(2rem, env(safe-area-inset-bottom));
        }
        .psh-setup-bg {
            position: fixed;
            inset: 0;
            pointer-events: none;
            overflow: hidden;
            z-index: 0;
        }
        .psh-setup-glow-top {
            position: absolute;
            top: -16%;
            left: 50%;
            transform: translateX(-50%);
            width: min(640px, 135vw);
            height: 400px;
            background: radial-gradient(ellipse at center, rgba(239, 68, 68, 0.22) 0%, rgba(185, 28, 28, 0.06) 45%, transparent 72%);
            filter: blur(30px);
        }
        .psh-setup-glow-bottom {
            position: absolute;
            bottom: -18%;
            left: -10%;
            width: min(420px, 90vw);
            height: 320px;
            background: radial-gradient(circle at center, rgba(220, 38, 38, 0.12) 0%, transparent 70%);
            filter: blur(36px);
        }
        .psh-setup-grid-bg {
            position: absolute;
            inset: 0;
            background-image:
                linear-gradient(rgba(255, 255, 255, 0.022) 1px, transparent 1px),
                linear-gradient(90deg, rgba(255, 255, 255, 0.022) 1px, transparent 1px);
            background-size: 36px 36px;
            mask-image: radial-gradient(ellipse 85% 75% at 50% 30%, #000 30%, transparent 100%);
            -webkit-mask-image: radial-gradient(ellipse 85% 75% at 50% 30%, #000 30%, transparent 100%);
        }
        .psh-setup-card {
            position: relative;
            z-index: 1;
            max-width: 460px;
            margin: 0.75rem auto 1.5rem;
            background: linear-gradient(180deg, rgba(22, 22, 27, 0.94) 0%, rgba(13, 13, 16, 0.96) 100%);
            backdrop-filter: blur(18px);
            -webkit-backdrop-filter: blur(18px);
            border: 1px solid rgba(255, 255, 255, 0.09);
            border-radius: 26px;
            padding: 1.55rem 1.3rem 1.4rem;
            box-shadow: 0 24px 64px rgba(0, 0, 0, 0.65), inset 0 1px 0 rgba(255, 255, 255, 0.06);
            animation: pshWelcomeFadeUp 0.45s cubic-bezier(0.22, 1, 0.36, 1) both;
        }
        .psh-setup-header {
            margin-bottom: 1.3rem;
        }
        .psh-setup-badge-row {
            display: inline-flex;
            align-items: center;
            gap: 0.5rem;
            padding: 0.28rem 0.7rem 0.28rem 0.3rem;
            border-radius: 999px;
            background: rgba(239, 68, 68, 0.11);
            border: 1px solid rgba(239, 68, 68, 0.28);
            margin-bottom: 0.85rem;
        }
        .psh-setup-logo {
            width: 24px;
            height: 24px;
            border-radius: 999px;
            background: linear-gradient(135deg, #ef4444 0%, #b91c1c 100%);
            display: inline-flex;
            align-items: center;
            justify-content: center;
            box-shadow: 0 4px 12px rgba(239, 68, 68, 0.4);
        }
        .psh-setup-eyebrow {
            font-size: 0.68rem;
            font-weight: 800;
            letter-spacing: 0.09em;
            text-transform: uppercase;
            color: #fca5a5;
        }
        .psh-setup-title {
            font-size: clamp(1.48rem, 5.4vw, 1.75rem);
            font-weight: 900;
            letter-spacing: -0.03em;
            line-height: 1.12;
            color: #fafafa;
            margin-bottom: 0.42rem;
        }
        .psh-setup-sub {
            font-size: 0.84rem;
            line-height: 1.5;
            color: #a1a1aa;
            font-weight: 500;
        }

        /* Form fields & inputs */
        .psh-setup-field {
            margin-bottom: 0.95rem;
            min-width: 0;
        }
        .psh-setup-row {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 0.7rem;
        }
        .psh-setup-lbl {
            font-size: 0.71rem;
            font-weight: 800;
            letter-spacing: 0.06em;
            text-transform: uppercase;
            color: #a1a1aa;
            margin-bottom: 0.42rem;
        }
        .psh-input-wrap {
            position: relative;
            display: flex;
            align-items: center;
        }
        .psh-input-icon {
            position: absolute;
            left: 0.88rem;
            color: #71717a;
            display: inline-flex;
            pointer-events: none;
            transition: color 0.2s ease;
        }
        .psh-input-unit {
            position: absolute;
            right: 0.82rem;
            font-size: 0.75rem;
            font-weight: 800;
            color: #71717a;
            pointer-events: none;
            letter-spacing: 0.02em;
        }
        .psh-setup-inp {
            width: 100%;
            min-height: 48px;
            background: rgba(9, 9, 12, 0.9);
            border: 1px solid rgba(255, 255, 255, 0.1);
            border-radius: 14px;
            color: #fafafa;
            font-size: 0.95rem;
            font-weight: 600;
            padding: 0.78rem 0.9rem;
            margin-bottom: 0;
            outline: none;
            font-variant-numeric: tabular-nums;
            color-scheme: dark;
            transition: border-color 0.2s ease, box-shadow 0.2s ease, background 0.2s ease;
        }
        .psh-setup-inp::placeholder {
            color: #52525b;
            font-weight: 500;
        }
        .psh-setup-inp.psh-has-icon {
            padding-left: 2.5rem;
        }
        .psh-setup-inp.psh-has-unit {
            padding-right: 2.4rem;
        }
        .psh-setup-inp:focus {
            border-color: #ef4444;
            background: #0c0c10;
            box-shadow: 0 0 0 3px rgba(239, 68, 68, 0.16);
        }
        .psh-input-wrap:focus-within .psh-input-icon {
            color: #f87171;
        }
        .psh-date-inp {
            padding-right: 0.65rem;
            font-size: 0.88rem;
        }

        /* Goal selector cards */
        .psh-mode-grid {
            display: grid;
            grid-template-columns: repeat(3, minmax(0, 1fr));
            gap: 0.58rem;
            margin-bottom: 0.15rem;
        }
        .psh-mode-opt {
            position: relative;
            background: rgba(9, 9, 12, 0.82);
            border: 1px solid rgba(255, 255, 255, 0.09);
            border-radius: 16px;
            padding: 0.88rem 0.45rem 0.78rem;
            display: flex;
            flex-direction: column;
            align-items: center;
            text-align: center;
            gap: 0.28rem;
            cursor: pointer;
            transition: border-color 0.2s ease, background 0.2s ease, transform 0.16s ease, box-shadow 0.2s ease;
        }
        .psh-mode-opt:hover {
            border-color: rgba(255, 255, 255, 0.2);
            background: rgba(24, 24, 30, 0.85);
        }
        .psh-mode-opt:active {
            transform: scale(0.97);
        }
        .psh-mode-check {
            position: absolute;
            top: 8px;
            right: 8px;
            width: 8px;
            height: 8px;
            border-radius: 50%;
            background: rgba(255, 255, 255, 0.12);
            transition: background 0.2s ease, box-shadow 0.2s ease;
        }
        .psh-mode-icon {
            width: 38px;
            height: 38px;
            border-radius: 12px;
            background: rgba(255, 255, 255, 0.05);
            border: 1px solid rgba(255, 255, 255, 0.07);
            color: #a1a1aa;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            margin-bottom: 0.18rem;
            transition: background 0.2s ease, border-color 0.2s ease, color 0.2s ease;
        }
        .psh-mode-name {
            font-size: 0.84rem;
            font-weight: 800;
            color: #e4e4e7;
            letter-spacing: -0.01em;
        }
        .psh-mode-sub {
            font-size: 0.68rem;
            font-weight: 600;
            color: #71717a;
        }
        .psh-mode-opt.active {
            background: linear-gradient(180deg, rgba(239, 68, 68, 0.18) 0%, rgba(185, 28, 28, 0.08) 100%);
            border-color: rgba(239, 68, 68, 0.65);
            box-shadow: 0 10px 26px rgba(239, 68, 68, 0.16), inset 0 1px 0 rgba(255, 255, 255, 0.08);
        }
        .psh-mode-opt.active .psh-mode-check {
            background: #ef4444;
            box-shadow: 0 0 10px rgba(239, 68, 68, 0.9);
        }
        .psh-mode-opt.active .psh-mode-icon {
            background: rgba(239, 68, 68, 0.18);
            border-color: rgba(239, 68, 68, 0.42);
            color: #fca5a5;
        }
        .psh-mode-opt.active .psh-mode-name {
            color: #ffffff;
        }
        .psh-mode-opt.active .psh-mode-sub {
            color: #fca5a5;
        }

        /* Live BMI card */
        .psh-bmi-card {
            background: linear-gradient(135deg, rgba(239, 68, 68, 0.1) 0%, rgba(20, 20, 26, 0.92) 60%);
            border: 1px solid rgba(239, 68, 68, 0.28);
            border-radius: 16px;
            padding: 0.9rem 1rem 0.85rem;
            margin-bottom: 0.95rem;
        }
        .psh-bmi-top {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 0.75rem;
            margin-bottom: 0.65rem;
        }
        .psh-bmi-kicker {
            font-size: 0.66rem;
            font-weight: 800;
            letter-spacing: 0.08em;
            text-transform: uppercase;
            color: #a1a1aa;
        }
        .psh-bmi-val {
            font-size: 1.65rem;
            font-weight: 900;
            color: #fafafa;
            line-height: 1.1;
            font-variant-numeric: tabular-nums;
            margin-top: 2px;
        }
        .psh-bmi-pill {
            background: rgba(239, 68, 68, 0.16);
            border: 1px solid rgba(239, 68, 68, 0.36);
            color: #fca5a5;
            font-size: 0.74rem;
            font-weight: 800;
            padding: 0.32rem 0.72rem;
            border-radius: 999px;
            white-space: nowrap;
        }
        .psh-bmi-bar {
            display: grid;
            grid-template-columns: 1fr 1.2fr 1fr 1fr;
            gap: 3px;
            height: 5px;
            border-radius: 999px;
            overflow: hidden;
        }
        .psh-bmi-seg { height: 100%; opacity: 0.75; }
        .psh-bmi-under { background: #38bdf8; }
        .psh-bmi-ok { background: #4ade80; }
        .psh-bmi-over { background: #fbbf24; }
        .psh-bmi-obese { background: #ef4444; }
        .psh-bmi-labels {
            display: grid;
            grid-template-columns: 1fr 1.2fr 1fr 1fr;
            font-size: 0.62rem;
            color: #71717a;
            font-weight: 700;
            margin-top: 0.32rem;
            text-align: center;
        }

        /* CTA button */
        .psh-setup-cta {
            width: 100%;
            min-height: 54px;
            margin-top: 0.35rem;
            padding: 0.95rem 1.3rem;
            border: none;
            border-radius: 16px;
            background: linear-gradient(135deg, #ef4444 0%, #dc2626 55%, #b91c1c 100%);
            color: #ffffff;
            font-size: 1rem;
            font-weight: 800;
            letter-spacing: -0.01em;
            cursor: pointer;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 0.55rem;
            box-shadow: 0 12px 30px rgba(239, 68, 68, 0.36), inset 0 1px 0 rgba(255, 255, 255, 0.24);
            transition: transform 0.16s ease, box-shadow 0.2s ease, filter 0.2s ease;
        }
        .psh-setup-cta:hover {
            filter: brightness(1.06);
            box-shadow: 0 16px 36px rgba(239, 68, 68, 0.45), inset 0 1px 0 rgba(255, 255, 255, 0.28);
        }
        .psh-setup-cta:active {
            transform: scale(0.98);
        }
        .psh-setup-cta-arrow {
            display: inline-flex;
            transition: transform 0.2s ease;
        }
        .psh-setup-cta:hover .psh-setup-cta-arrow {
            transform: translateX(3px);
        }
        .psh-setup-note {
            margin-top: 0.85rem;
            text-align: center;
            font-size: 0.72rem;
            font-weight: 600;
            color: #71717a;
        }

        @media (max-width: 360px) {
            .psh-setup-card { padding: 1.25rem 1rem; }
            .psh-setup-row { grid-template-columns: 1fr; gap: 0; }
        }
        @media (min-width: 720px) {
            .psh-setup-card {
                margin: 2.5rem auto;
                padding: 1.9rem 1.85rem 1.7rem;
            }
        }

        /* =========================================================
           PSH DIET — FULL APP PREMIUM FITNESS-TECH UI POLISH
           ========================================================= */
        :root {
            --bg: #08080a;
            --surface: #121216;
            --surface-2: #19191f;
            --border: rgba(255, 255, 255, 0.08);
            --border-strong: rgba(255, 255, 255, 0.14);
            --red: #ef4444;
            --red-dark: #b91c1c;
            --red-soft: rgba(239, 68, 68, 0.13);
            --text: #fafafa;
            --muted: #9a9aa6;
            --radius-card: 22px;
            --shadow-card: 0 14px 36px rgba(0, 0, 0, 0.42), inset 0 1px 0 rgba(255, 255, 255, 0.045);
        }

        html, body {
            background: #08080a;
            background-image:
                radial-gradient(ellipse 80% 420px at 50% -120px, rgba(239, 68, 68, 0.12) 0%, transparent 72%);
            background-attachment: fixed;
            color: var(--text);
            -webkit-font-smoothing: antialiased;
            -moz-osx-font-smoothing: grayscale;
        }
        body {
            padding-bottom: calc(96px + env(safe-area-inset-bottom));
        }

        /* TOAST & NETWORK BAR */
        #toast {
            background: rgba(20, 20, 25, 0.94);
            backdrop-filter: blur(14px);
            -webkit-backdrop-filter: blur(14px);
            border: 1px solid rgba(255, 255, 255, 0.12);
            border-left: 3px solid var(--red);
            padding: 0.72rem 1.25rem;
            font-size: 0.82rem;
            font-weight: 700;
            letter-spacing: -0.01em;
            box-shadow: 0 18px 40px rgba(0, 0, 0, 0.72);
        }
        #toast.visible { top: max(16px, env(safe-area-inset-top)); }
        #slowNetBar {
            background: rgba(239, 68, 68, 0.14);
            border-bottom: 1px solid rgba(239, 68, 68, 0.32);
            backdrop-filter: blur(8px);
            font-size: 0.76rem;
        }

        /* HEADER */
        .app-header {
            background: rgba(8, 8, 10, 0.82);
            backdrop-filter: blur(18px);
            -webkit-backdrop-filter: blur(18px);
            border-bottom: 1px solid rgba(255, 255, 255, 0.06);
            padding-top: env(safe-area-inset-top);
        }
        .header-inner {
            padding: 0.78rem 1rem;
        }
        .btn-coach {
            background: linear-gradient(135deg, rgba(239, 68, 68, 0.16) 0%, rgba(24, 24, 30, 0.94) 100%);
            border: 1px solid rgba(239, 68, 68, 0.38);
            box-shadow: 0 6px 20px rgba(239, 68, 68, 0.14), inset 0 1px 0 rgba(255, 255, 255, 0.08);
            padding: 0.48rem 1.02rem;
            font-size: 0.83rem;
            font-weight: 800;
            letter-spacing: -0.01em;
            transition: transform 0.16s ease, border-color 0.2s ease, box-shadow 0.2s ease;
        }
        .btn-coach:hover {
            border-color: rgba(239, 68, 68, 0.65);
            box-shadow: 0 8px 24px rgba(239, 68, 68, 0.24);
        }
        .btn-coach:active { transform: scale(0.96); }
        .pill-badge {
            background: rgba(20, 20, 26, 0.88);
            border: 1px solid rgba(255, 255, 255, 0.09);
            box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.04);
            padding: 0.44rem 0.8rem;
            font-size: 0.76rem;
            font-weight: 800;
            font-variant-numeric: tabular-nums;
            letter-spacing: 0.02em;
            transition: border-color 0.2s ease, transform 0.15s ease;
        }
        .pill-badge:active { transform: scale(0.96); }
        #btnModeBadge {
            background: rgba(239, 68, 68, 0.12);
            border-color: rgba(239, 68, 68, 0.3);
            color: #fca5a5 !important;
        }

        /* 7-DAY DATE STRIP */
        .week-bar {
            padding: 0.85rem 1rem 0.4rem;
            gap: 0.36rem;
        }
        .day-item {
            padding: 0.5rem 0.18rem;
            border-radius: 18px;
            background: rgba(255, 255, 255, 0.015);
            border: 1px solid rgba(255, 255, 255, 0.04);
            transition: background 0.2s ease, border-color 0.2s ease, transform 0.16s ease;
        }
        .day-item:active { transform: scale(0.95); }
        .day-item .d-name {
            font-size: 0.68rem;
            font-weight: 700;
            letter-spacing: 0.03em;
            text-transform: uppercase;
            color: #71717a;
        }
        .day-item .d-num {
            width: 34px;
            height: 34px;
            background: rgba(255, 255, 255, 0.03);
            border: 1px solid rgba(255, 255, 255, 0.06);
            font-size: 0.84rem;
            font-weight: 800;
            font-variant-numeric: tabular-nums;
            transition: background 0.2s ease, border-color 0.2s ease, box-shadow 0.2s ease;
        }
        .day-item.active {
            background: linear-gradient(180deg, rgba(239, 68, 68, 0.18) 0%, rgba(185, 28, 28, 0.06) 100%);
            border-color: rgba(239, 68, 68, 0.42);
            box-shadow: 0 8px 20px rgba(239, 68, 68, 0.14);
        }
        .day-item.active .d-name { color: #fca5a5; }
        .day-item.active .d-num {
            background: linear-gradient(135deg, #ef4444 0%, #dc2626 100%);
            border-color: rgba(255, 255, 255, 0.2);
            color: #fff;
            box-shadow: 0 4px 14px rgba(239, 68, 68, 0.42);
        }

        /* SECTION HEADERS & PANELS */
        .main-wrap {
            padding: 0.35rem 1rem 0.5rem;
        }
        .sec-header {
            margin: 1.25rem 0 0.62rem;
            padding: 0 0.15rem;
        }
        .sec-header h2 {
            font-size: 1.08rem;
            font-weight: 900;
            letter-spacing: -0.025em;
            color: #fafafa;
        }
        .sec-link {
            font-size: 0.78rem;
            font-weight: 700;
            color: #9a9aa6;
            padding: 0.2rem 0.45rem;
            border-radius: 999px;
            transition: color 0.18s ease, background 0.18s ease;
        }
        .sec-link:hover {
            color: #fafafa;
            background: rgba(255, 255, 255, 0.06);
        }
        .panel {
            background: linear-gradient(180deg, rgba(22, 22, 28, 0.94) 0%, rgba(14, 14, 18, 0.96) 100%);
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: var(--radius-card);
            padding: 1.3rem 1.25rem;
            margin-bottom: 0.95rem;
            box-shadow: var(--shadow-card);
        }

        /* BUDGET & CIRCULAR CALORIE GAUGE */
        .budget-grid {
            grid-template-columns: 78px 1fr 78px;
            gap: 0.25rem;
        }
        .b-stat-label {
            font-size: 0.72rem;
            font-weight: 700;
            color: #9a9aa6;
            letter-spacing: 0.02em;
        }
        .b-stat-num {
            font-size: 1.32rem;
            font-weight: 900;
            letter-spacing: -0.03em;
            font-variant-numeric: tabular-nums;
            color: #fafafa;
        }
        .b-stat-unit {
            font-size: 0.69rem;
            font-weight: 700;
            color: #71717a;
            text-transform: uppercase;
            letter-spacing: 0.04em;
        }
        .arc-box svg {
            filter: drop-shadow(0 6px 18px rgba(239, 68, 68, 0.24));
        }
        #gaugeProgressPath {
            transition: stroke-dashoffset 0.55s cubic-bezier(0.22, 1, 0.36, 1);
        }
        #valRemaining {
            font-variant-numeric: tabular-nums;
            letter-spacing: -0.04em;
        }
        .goal-chip {
            background: rgba(255, 255, 255, 0.05);
            border: 1px solid rgba(255, 255, 255, 0.1);
            padding: 0.44rem 1.05rem;
            font-size: 0.78rem;
            font-weight: 800;
            font-variant-numeric: tabular-nums;
            transition: background 0.18s ease, border-color 0.18s ease, transform 0.15s ease;
        }
        .goal-chip:hover {
            background: rgba(239, 68, 68, 0.14);
            border-color: rgba(239, 68, 68, 0.36);
        }
        .goal-chip:active { transform: scale(0.97); }
        .macros-grid {
            gap: 0.9rem;
            padding-top: 1.05rem;
            border-top: 1px solid rgba(255, 255, 255, 0.07);
        }
        .macro-lbl {
            font-size: 0.72rem;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: #9a9aa6;
        }
        .macro-val {
            font-size: 0.86rem;
            font-weight: 800;
            font-variant-numeric: tabular-nums;
            color: #fafafa;
        }
        .bar-track {
            height: 6px;
            background: rgba(255, 255, 255, 0.07);
            border-radius: 999px;
            overflow: hidden;
        }
        .bar-fill {
            background: linear-gradient(90deg, #dc2626 0%, #f87171 100%);
            border-radius: 999px;
            box-shadow: 0 0 10px rgba(239, 68, 68, 0.45);
            transition: width 0.45s cubic-bezier(0.22, 1, 0.36, 1);
        }

        /* EATEN BANNER */
        .eaten-banner {
            background:
                radial-gradient(circle at 50% 0%, rgba(255, 110, 110, 0.22) 0%, transparent 58%),
                linear-gradient(160deg, #991b1b 0%, #450a0a 65%, #1c090b 100%);
            border: 1px solid rgba(239, 68, 68, 0.38);
            border-radius: 24px;
            padding: 1.65rem 1.25rem;
            box-shadow: 0 16px 40px rgba(153, 27, 27, 0.24), inset 0 1px 0 rgba(255, 255, 255, 0.14);
        }
        .btn-log-now {
            background: rgba(9, 9, 12, 0.92);
            border: 1px solid rgba(255, 255, 255, 0.18);
            box-shadow: 0 10px 26px rgba(0, 0, 0, 0.52);
            letter-spacing: -0.01em;
            transition: transform 0.16s ease, background 0.2s ease, border-color 0.2s ease;
        }
        .btn-log-now:hover {
            background: #141418;
            border-color: rgba(255, 255, 255, 0.3);
        }
        .btn-log-now:active { transform: scale(0.97); }

        /* MEAL ITEMS & SOFT BUTTONS */
        .meal-item {
            padding: 0.92rem 0;
            border-bottom: 1px solid rgba(255, 255, 255, 0.06);
        }
        .meal-title {
            font-size: 0.93rem;
            font-weight: 800;
            letter-spacing: -0.01em;
        }
        .meal-sub {
            font-size: 0.74rem;
            color: #9a9aa6;
            font-variant-numeric: tabular-nums;
        }
        .stepper-box {
            background: rgba(9, 9, 12, 0.78);
            border: 1px solid rgba(255, 255, 255, 0.09);
            padding: 0.22rem 0.42rem;
        }
        .step-btn {
            background: rgba(255, 255, 255, 0.08);
            transition: background 0.15s ease, transform 0.12s ease;
        }
        .step-btn:active {
            background: var(--red);
            transform: scale(0.92);
        }
        .remove-btn {
            background: rgba(239, 68, 68, 0.12);
            border: 1px solid rgba(239, 68, 68, 0.28);
            transition: background 0.16s ease, transform 0.12s ease;
        }
        .remove-btn:active {
            background: rgba(239, 68, 68, 0.26);
            transform: scale(0.92);
        }
        .btn-soft-red {
            background: linear-gradient(180deg, rgba(239, 68, 68, 0.14) 0%, rgba(239, 68, 68, 0.08) 100%);
            border: 1px solid rgba(239, 68, 68, 0.3);
            color: #fca5a5;
            border-radius: 14px;
            font-size: 0.86rem;
            font-weight: 800;
            letter-spacing: -0.01em;
            transition: background 0.18s ease, border-color 0.18s ease, transform 0.14s ease;
        }
        .btn-soft-red:hover {
            background: rgba(239, 68, 68, 0.2);
            border-color: rgba(239, 68, 68, 0.5);
            color: #fff;
        }
        .btn-soft-red:active { transform: scale(0.98); }

        /* WATER TRACKER */
        .water-cups {
            gap: 0.46rem;
        }
        .cup {
            height: 44px;
            border-radius: 5px 5px 10px 10px;
            background: rgba(255, 255, 255, 0.06);
            border: 1px solid rgba(255, 255, 255, 0.09);
            color: #71717a;
            transition: transform 0.16s ease, background 0.22s ease, border-color 0.22s ease, box-shadow 0.22s ease;
        }
        .cup:active { transform: scale(0.92); }
        .cup.active {
            background: linear-gradient(180deg, #f87171 0%, #dc2626 100%);
            border-color: rgba(255, 255, 255, 0.2);
            color: #fff;
            box-shadow: 0 6px 16px rgba(239, 68, 68, 0.32);
        }

        /* WEIGHT & CALENDAR */
        .btn-update-wt {
            background: rgba(239, 68, 68, 0.14);
            border: 1px solid rgba(239, 68, 68, 0.34);
            color: #fca5a5;
            border-radius: 12px;
            font-size: 0.8rem;
            padding: 0.56rem 0.92rem;
            transition: background 0.18s ease, transform 0.14s ease;
        }
        .btn-update-wt:active { transform: scale(0.96); }
        .cal-box {
            background: rgba(9, 9, 12, 0.72);
            border: 1px solid rgba(255, 255, 255, 0.07);
            border-radius: 16px;
            padding: 0.95rem;
        }
        .cal-d {
            border-radius: 9px;
            padding: 0.36rem 0;
            font-variant-numeric: tabular-nums;
            background: rgba(255, 255, 255, 0.025);
        }
        .cal-d.today {
            border: 1px solid rgba(255, 255, 255, 0.65);
            background: rgba(255, 255, 255, 0.08);
            color: #fff;
        }
        .cal-d.goal-day {
            background: linear-gradient(135deg, #ef4444 0%, #b91c1c 100%);
            color: #fff;
            box-shadow: 0 4px 12px rgba(239, 68, 68, 0.42);
        }

        /* MOOD */
        .mood-btn {
            width: 54px;
            height: 54px;
            border-radius: 18px;
            background: rgba(9, 9, 12, 0.8);
            border: 1px solid rgba(255, 255, 255, 0.08);
            transition: transform 0.18s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.2s ease, background 0.2s ease, box-shadow 0.2s ease;
        }
        .mood-btn.selected {
            border-color: rgba(239, 68, 68, 0.7);
            background: linear-gradient(180deg, rgba(239, 68, 68, 0.2) 0%, rgba(185, 28, 28, 0.08) 100%);
            box-shadow: 0 8px 22px rgba(239, 68, 68, 0.22);
            transform: scale(1.1);
        }

        /* BOTTOM NAVIGATION BAR & FAB */
        .bottom-bar {
            height: calc(68px + env(safe-area-inset-bottom));
            padding-bottom: env(safe-area-inset-bottom);
            background: rgba(10, 10, 13, 0.9);
            backdrop-filter: blur(20px);
            -webkit-backdrop-filter: blur(20px);
            border-top: 1px solid rgba(255, 255, 255, 0.08);
            box-shadow: 0 -10px 30px rgba(0, 0, 0, 0.48);
        }
        .tab-link {
            color: #71717a;
            font-size: 0.68rem;
            font-weight: 700;
            letter-spacing: 0.01em;
            transition: color 0.18s ease, transform 0.14s ease;
        }
        .tab-link.active {
            color: #f87171;
        }
        .tab-link:active { transform: scale(0.92); }
        .scan-fab {
            width: 60px;
            height: 60px;
            background: linear-gradient(135deg, #ef4444 0%, #dc2626 60%, #991b1b 100%);
            border: 4px solid #08080a;
            margin-top: -28px;
            box-shadow: 0 10px 28px rgba(239, 68, 68, 0.5), inset 0 1px 0 rgba(255, 255, 255, 0.26);
            transition: transform 0.16s ease, box-shadow 0.2s ease, filter 0.2s ease;
        }
        .scan-fab:hover {
            filter: brightness(1.06);
            box-shadow: 0 12px 32px rgba(239, 68, 68, 0.62);
        }
        .scan-fab:active { transform: scale(0.93); }

        /* BOTTOM SHEETS, FOOD SEARCH & MODALS */
        .overlay {
            background: rgba(0, 0, 0, 0.72);
            backdrop-filter: blur(10px);
            -webkit-backdrop-filter: blur(10px);
        }
        .sheet {
            background: linear-gradient(180deg, #17171d 0%, #0f0f13 100%);
            border-top: 1px solid rgba(255, 255, 255, 0.12);
            border-left: 1px solid rgba(255, 255, 255, 0.06);
            border-right: 1px solid rgba(255, 255, 255, 0.06);
            border-radius: 28px 28px 0 0;
            padding: 1.25rem 1.2rem max(1.8rem, env(safe-area-inset-bottom));
            box-shadow: 0 -20px 60px rgba(0, 0, 0, 0.65);
        }
        .search-bar {
            background: rgba(9, 9, 12, 0.92);
            border: 1px solid rgba(255, 255, 255, 0.1);
            padding: 0.66rem 0.72rem 0.66rem 1rem;
            transition: border-color 0.2s ease, box-shadow 0.2s ease;
        }
        .search-bar:focus-within {
            border-color: rgba(239, 68, 68, 0.6);
            box-shadow: 0 0 0 3px rgba(239, 68, 68, 0.14);
        }
        .tabs-row {
            border-bottom: 1px solid rgba(255, 255, 255, 0.08);
            gap: 1.15rem;
        }
        .tab-opt {
            font-size: 0.82rem;
            font-weight: 700;
            color: #8a8a96;
            padding-bottom: 0.45rem;
            transition: color 0.18s ease;
        }
        .tab-opt.active {
            color: #f87171;
            border-bottom: 2px solid #ef4444;
        }
        .quick-actions {
            grid-template-columns: repeat(5, minmax(0, 1fr));
            gap: 0.48rem;
        }
        .qa-card {
            background: rgba(255, 255, 255, 0.035);
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 14px;
            padding: 0.75rem 0.25rem;
            font-size: 0.68rem;
            font-weight: 700;
            color: #d4d4d8;
            transition: border-color 0.18s ease, background 0.18s ease, transform 0.14s ease;
        }
        .qa-card:hover {
            border-color: rgba(239, 68, 68, 0.4);
            background: rgba(239, 68, 68, 0.09);
            color: #fff;
        }
        .qa-card:active { transform: scale(0.95); }
        .preset-card {
            background: rgba(255, 255, 255, 0.03);
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 16px;
            padding: 0.82rem 0.95rem;
            transition: border-color 0.18s ease, background 0.18s ease, transform 0.14s ease;
        }
        .preset-card:hover {
            border-color: rgba(239, 68, 68, 0.35);
            background: rgba(255, 255, 255, 0.05);
        }
        .preset-card:active { transform: scale(0.99); }
        .add-circle {
            background: rgba(239, 68, 68, 0.14);
            border: 1px solid rgba(239, 68, 68, 0.32);
            color: #fca5a5;
            transition: background 0.18s ease, color 0.18s ease, transform 0.14s ease;
        }
        .add-circle:active {
            background: #ef4444;
            color: #fff;
            transform: scale(0.92);
        }

        /* SHARED PRIMARY BUTTONS & INPUTS (non-setup modals) */
        .field-inp {
            background: rgba(9, 9, 12, 0.9);
            border: 1px solid rgba(255, 255, 255, 0.1);
            border-radius: 14px;
            color-scheme: dark;
            transition: border-color 0.2s ease, box-shadow 0.2s ease;
        }
        .field-inp:focus {
            border-color: #ef4444;
            box-shadow: 0 0 0 3px rgba(239, 68, 68, 0.14);
        }
        .btn-primary {
            background: linear-gradient(135deg, #ef4444 0%, #dc2626 55%, #b91c1c 100%);
            border-radius: 15px;
            box-shadow: 0 10px 26px rgba(239, 68, 68, 0.34), inset 0 1px 0 rgba(255, 255, 255, 0.22);
            transition: transform 0.15s ease, filter 0.18s ease, box-shadow 0.2s ease;
        }
        .btn-primary:hover {
            filter: brightness(1.06);
            box-shadow: 0 12px 30px rgba(239, 68, 68, 0.44);
        }
        .btn-primary:active { transform: scale(0.98); }

        /* FOOTER CREDIT */
        .footer-credit a {
            background: rgba(20, 20, 26, 0.9);
            border: 1px solid rgba(255, 255, 255, 0.09);
            box-shadow: 0 6px 18px rgba(0, 0, 0, 0.28);
            transition: border-color 0.18s ease, transform 0.14s ease;
        }
        .footer-credit a:hover {
            border-color: rgba(239, 68, 68, 0.42);
        }
        .footer-credit a:active { transform: scale(0.97); }

        /* COMPACT HEADER INSTALL BUTTON */
        .psh-install-pill {
            display: inline-flex;
            align-items: center;
            gap: 0.32rem;
            padding: 0.42rem 0.72rem;
            border-radius: 999px;
            background: linear-gradient(135deg, rgba(239, 68, 68, 0.2) 0%, rgba(185, 28, 28, 0.1) 100%);
            border: 1px solid rgba(239, 68, 68, 0.42);
            color: #fafafa;
            font-size: 0.73rem;
            font-weight: 800;
            text-decoration: none;
            cursor: pointer;
            white-space: nowrap;
            box-shadow: 0 4px 14px rgba(239, 68, 68, 0.16);
            transition: transform 0.15s ease, border-color 0.2s ease, background 0.2s ease;
        }
        .psh-install-pill:hover {
            border-color: rgba(239, 68, 68, 0.72);
            background: linear-gradient(135deg, rgba(239, 68, 68, 0.3) 0%, rgba(185, 28, 28, 0.18) 100%);
        }
        .psh-install-pill:active { transform: scale(0.95); }
        .psh-install-pill.psh-install-hidden { display: none !important; }
        @media (max-width: 370px) {
            .psh-install-pill { padding: 0.4rem 0.56rem; font-size: 0.7rem; }
            .btn-coach { padding: 0.44rem 0.78rem; font-size: 0.78rem; }
            .pill-badge { padding: 0.4rem 0.62rem; font-size: 0.72rem; }
        }

        /* =========================================================
           PSH DIET — 5-STAR RATING & FEEDBACK SYSTEM (SCOPED)
           ========================================================= */
        .footer-credit {
            display: flex;
            align-items: center;
            justify-content: center;
            flex-wrap: wrap;
            gap: 0.55rem;
        }
        .psh-rate-pill {
            display: inline-flex;
            align-items: center;
            gap: 0.38rem;
            background: linear-gradient(135deg, rgba(239, 68, 68, 0.16) 0%, rgba(20, 20, 26, 0.92) 100%);
            border: 1px solid rgba(239, 68, 68, 0.36);
            color: #fafafa;
            padding: 0.48rem 0.95rem;
            border-radius: 999px;
            font-size: 0.8rem;
            font-weight: 700;
            cursor: pointer;
            box-shadow: 0 6px 18px rgba(0, 0, 0, 0.28);
            transition: border-color 0.18s ease, transform 0.14s ease, background 0.18s ease;
        }
        .psh-rate-pill:hover {
            border-color: rgba(239, 68, 68, 0.65);
            background: linear-gradient(135deg, rgba(239, 68, 68, 0.24) 0%, rgba(24, 24, 30, 0.95) 100%);
        }
        .psh-rate-pill:active { transform: scale(0.96); }
        .psh-rate-star-ic { color: #fbbf24; font-size: 0.9rem; line-height: 1; }

        .psh-fb-card {
            margin-top: 1.15rem;
            background:
                radial-gradient(circle at 100% 0%, rgba(239, 68, 68, 0.16) 0%, transparent 55%),
                linear-gradient(180deg, rgba(22, 22, 28, 0.96) 0%, rgba(14, 14, 18, 0.98) 100%);
            border: 1px solid rgba(239, 68, 68, 0.28);
            border-radius: 22px;
            padding: 1.2rem 1.15rem;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 0.9rem;
            box-shadow: 0 14px 36px rgba(0, 0, 0, 0.42), inset 0 1px 0 rgba(255, 255, 255, 0.05);
        }
        .psh-fb-card-title {
            font-size: 0.96rem;
            font-weight: 850;
            color: #fafafa;
            letter-spacing: -0.015em;
        }
        .psh-fb-card-sub {
            font-size: 0.76rem;
            color: #a1a1aa;
            margin-top: 0.2rem;
            line-height: 1.4;
        }
        .psh-fb-card-btn {
            background: linear-gradient(135deg, #ef4444 0%, #dc2626 100%);
            border: none;
            color: #fff;
            font-size: 0.78rem;
            font-weight: 800;
            padding: 0.62rem 1rem;
            border-radius: 13px;
            cursor: pointer;
            white-space: nowrap;
            flex-shrink: 0;
            box-shadow: 0 8px 20px rgba(239, 68, 68, 0.34);
            transition: transform 0.14s ease, filter 0.18s ease;
        }
        .psh-fb-card-btn:active { transform: scale(0.95); }

        #pshFeedbackOverlay {
            display: none;
            position: fixed;
            inset: 0;
            z-index: 260;
            background: rgba(0, 0, 0, 0.74);
            backdrop-filter: blur(10px);
            -webkit-backdrop-filter: blur(10px);
            align-items: flex-end;
            justify-content: center;
        }
        #pshFeedbackOverlay.psh-fb-open { display: flex; }
        .psh-fb-head {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 0.65rem;
        }
        .psh-fb-title {
            font-size: 1.12rem;
            font-weight: 900;
            letter-spacing: -0.02em;
            color: #fafafa;
        }
        .psh-fb-close {
            background: rgba(255, 255, 255, 0.06);
            border: 1px solid rgba(255, 255, 255, 0.1);
            color: #d4d4d8;
            width: 34px;
            height: 34px;
            border-radius: 50%;
            font-size: 1.35rem;
            line-height: 1;
            cursor: pointer;
            display: inline-flex;
            align-items: center;
            justify-content: center;
        }
        .psh-fb-sub {
            font-size: 0.82rem;
            color: #a1a1aa;
            margin-bottom: 1.1rem;
            line-height: 1.45;
        }
        .psh-stars-row {
            display: flex;
            justify-content: center;
            gap: 0.55rem;
            margin-bottom: 0.5rem;
        }
        .psh-star-btn {
            width: 48px;
            height: 48px;
            border-radius: 15px;
            background: rgba(255, 255, 255, 0.04);
            border: 1px solid rgba(255, 255, 255, 0.09);
            color: #52525b;
            cursor: pointer;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            transition: transform 0.16s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.18s ease, background 0.18s ease, color 0.18s ease, box-shadow 0.18s ease;
        }
        .psh-star-btn:active { transform: scale(0.92); }
        .psh-star-btn.active {
            background: rgba(251, 191, 36, 0.14);
            border-color: rgba(251, 191, 36, 0.5);
            color: #fbbf24;
            box-shadow: 0 8px 20px rgba(251, 191, 36, 0.18);
            transform: translateY(-2px);
        }
        .psh-star-btn.active svg { fill: #fbbf24; }
        .psh-rating-label {
            text-align: center;
            font-size: 0.8rem;
            font-weight: 800;
            color: #fca5a5;
            min-height: 1.25rem;
            margin-bottom: 1rem;
        }
        .psh-fb-tags {
            display: flex;
            flex-wrap: wrap;
            gap: 0.45rem;
            margin-bottom: 0.95rem;
        }
        .psh-fb-tag {
            background: rgba(255, 255, 255, 0.04);
            border: 1px solid rgba(255, 255, 255, 0.1);
            color: #d4d4d8;
            font-size: 0.74rem;
            font-weight: 700;
            padding: 0.42rem 0.78rem;
            border-radius: 999px;
            cursor: pointer;
            transition: border-color 0.18s ease, background 0.18s ease, color 0.18s ease;
        }
        .psh-fb-tag.selected {
            background: rgba(239, 68, 68, 0.18);
            border-color: rgba(239, 68, 68, 0.55);
            color: #fff;
        }
        .psh-fb-textarea {
            width: 100%;
            min-height: 92px;
            resize: vertical;
            background: rgba(9, 9, 12, 0.92);
            border: 1px solid rgba(255, 255, 255, 0.1);
            border-radius: 14px;
            color: #fafafa;
            font-size: 0.88rem;
            line-height: 1.45;
            padding: 0.82rem 0.9rem;
            margin-bottom: 0.95rem;
            outline: none;
            transition: border-color 0.2s ease, box-shadow 0.2s ease;
        }
        .psh-fb-textarea::placeholder { color: #63636e; }
        .psh-fb-textarea:focus {
            border-color: #ef4444;
            box-shadow: 0 0 0 3px rgba(239, 68, 68, 0.15);
        }
        .psh-fb-status {
            text-align: center;
            font-size: 0.78rem;
            font-weight: 700;
            min-height: 1.1rem;
            margin-top: 0.65rem;
            color: #fca5a5;
        }

        /* === PSH DIET PRO UI: FOOD LOGGER, AI COACH, QUOTA PILLS & SWITCH ANIMATIONS === */
        @keyframes pshFadeIn { from { opacity: 0; } to { opacity: 1; } }
        @keyframes pshSheetUp { from { opacity: 0; transform: translateY(42px) scale(0.985); } to { opacity: 1; transform: translateY(0) scale(1); } }
        @keyframes pshViewEnter { from { opacity: 0; transform: translateY(14px); } to { opacity: 1; transform: translateY(0); } }
        @keyframes pshTabSwap { from { opacity: 0; transform: translateY(8px); } to { opacity: 1; transform: translateY(0); } }
        @keyframes pshMsgIn { from { opacity: 0; transform: translateY(10px) scale(0.97); } to { opacity: 1; transform: translateY(0) scale(1); } }
        @keyframes pshPulseDot { 0%, 100% { opacity: 1; transform: scale(1); box-shadow: 0 0 0 0 rgba(74, 222, 128, 0.55); } 50% { opacity: 0.75; transform: scale(1.12); box-shadow: 0 0 0 6px rgba(74, 222, 128, 0); } }
        @keyframes pshTypingBounce { 0%, 80%, 100% { transform: translateY(0); opacity: 0.45; } 40% { transform: translateY(-5px); opacity: 1; } }

        .psh-view-enter { animation: pshViewEnter 0.32s cubic-bezier(0.22, 1, 0.36, 1) both; }
        .psh-tab-swap { animation: pshTabSwap 0.24s cubic-bezier(0.22, 1, 0.36, 1) both; }

        .overlay {
            background: rgba(5, 5, 8, 0.78) !important;
            backdrop-filter: blur(12px) !important;
            -webkit-backdrop-filter: blur(12px) !important;
            animation: pshFadeIn 0.2s ease-out both;
        }
        .overlay .sheet {
            background: linear-gradient(180deg, #17171e 0%, #0d0d11 100%) !important;
            border-top: 1px solid rgba(255, 255, 255, 0.11) !important;
            box-shadow: 0 -18px 50px rgba(0, 0, 0, 0.75), inset 0 1px 0 rgba(239, 68, 68, 0.22) !important;
            border-radius: 26px 26px 0 0 !important;
            padding-bottom: calc(1.35rem + env(safe-area-inset-bottom, 0px)) !important;
            animation: pshSheetUp 0.34s cubic-bezier(0.22, 1, 0.36, 1) both;
        }
        .psh-sheet-handle {
            width: 42px; height: 4px; border-radius: 999px;
            background: rgba(255, 255, 255, 0.18); margin: 0 auto 0.85rem;
        }
        .psh-logger-head {
            display: flex; align-items: center; justify-content: space-between; gap: 0.6rem;
            margin-bottom: 0.85rem;
        }
        .psh-logger-title {
            font-size: 1.08rem; font-weight: 850; letter-spacing: -0.02em; color: #fafafa;
            display: flex; align-items: center; gap: 0.45rem;
        }
        .psh-quota-pill {
            display: inline-flex; align-items: center; gap: 0.32rem;
            padding: 0.28rem 0.62rem; border-radius: 999px;
            background: rgba(239, 68, 68, 0.12);
            border: 1px solid rgba(239, 68, 68, 0.28);
            color: #fca5a5; font-size: 0.7rem; font-weight: 800; letter-spacing: 0.01em;
            white-space: nowrap; transition: all 0.25s ease;
        }
        .psh-quota-pill.low {
            background: rgba(245, 158, 11, 0.16); border-color: rgba(245, 158, 11, 0.4); color: #fcd34d;
        }
        .psh-quota-pill.empty {
            background: rgba(239, 68, 68, 0.24); border-color: rgba(239, 68, 68, 0.55); color: #fecaca;
        }

        /* Upgraded Search Bar */
        #foodOverlay .search-bar {
            background: rgba(255, 255, 255, 0.045) !important;
            border: 1px solid rgba(255, 255, 255, 0.1) !important;
            border-radius: 18px !important;
            padding: 0.42rem 0.45rem 0.42rem 0.85rem !important;
            gap: 0.55rem !important;
            transition: border-color 0.22s ease, box-shadow 0.22s ease, background 0.22s ease;
            margin-bottom: 0.85rem !important;
        }
        #foodOverlay .search-bar:focus-within {
            border-color: rgba(239, 68, 68, 0.65) !important;
            background: rgba(255, 255, 255, 0.065) !important;
            box-shadow: 0 0 0 3px rgba(239, 68, 68, 0.16) !important;
        }
        #foodOverlay #btnSearchGo {
            background: linear-gradient(135deg, #ef4444 0%, #dc2626 100%) !important;
            box-shadow: 0 4px 14px rgba(239, 68, 68, 0.35) !important;
            padding: 0.46rem 0.85rem !important;
            border-radius: 13px !important;
            font-size: 0.74rem !important;
            font-weight: 850 !important;
            letter-spacing: 0.01em;
            transition: transform 0.15s ease, box-shadow 0.15s ease;
        }
        #foodOverlay #btnSearchGo:active { transform: scale(0.94); }

        /* Upgraded Segmented Tabs */
        #foodOverlay .tabs-row {
            display: grid !important; grid-template-columns: repeat(4, 1fr);
            gap: 0.32rem !important; padding: 0.28rem !important;
            background: rgba(255, 255, 255, 0.04) !important;
            border: 1px solid rgba(255, 255, 255, 0.07) !important;
            border-radius: 15px !important; margin-bottom: 0.9rem !important;
            border-bottom: none !important;
        }
        #foodOverlay .tab-opt {
            display: inline-flex; align-items: center; justify-content: center; gap: 0.28rem;
            padding: 0.5rem 0.25rem !important; border-radius: 11px !important;
            font-size: 0.73rem !important; font-weight: 750 !important;
            color: #a1a1aa !important; border-bottom: none !important;
            transition: background 0.22s ease, color 0.22s ease, transform 0.15s ease;
            white-space: nowrap;
        }
        #foodOverlay .tab-opt:active { transform: scale(0.95); }
        #foodOverlay .tab-opt.active {
            background: linear-gradient(135deg, rgba(239, 68, 68, 0.22), rgba(220, 38, 38, 0.12)) !important;
            color: #ffffff !important;
            box-shadow: inset 0 0 0 1px rgba(239, 68, 68, 0.42), 0 4px 12px rgba(239, 68, 68, 0.15) !important;
        }

        /* Upgraded 5-Tile Quick Actions */
        #foodOverlay .quick-actions {
            display: grid !important; grid-template-columns: repeat(5, 1fr) !important;
            gap: 0.45rem !important; margin-bottom: 1rem !important;
        }
        #foodOverlay .qa-card {
            background: linear-gradient(180deg, rgba(255,255,255,0.055) 0%, rgba(255,255,255,0.025) 100%) !important;
            border: 1px solid rgba(255, 255, 255, 0.08) !important;
            border-radius: 16px !important; padding: 0.65rem 0.25rem !important;
            gap: 0.38rem !important;
            transition: transform 0.16s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.2s ease, background 0.2s ease;
        }
        #foodOverlay .qa-card:active {
            transform: scale(0.93) !important;
            border-color: rgba(239, 68, 68, 0.5) !important;
            background: rgba(239, 68, 68, 0.12) !important;
        }
        .psh-qa-ico {
            width: 34px; height: 34px; border-radius: 11px;
            display: inline-flex; align-items: center; justify-content: center;
            background: rgba(239, 68, 68, 0.14); color: #f87171;
            border: 1px solid rgba(239, 68, 68, 0.24);
        }
        #foodOverlay .qa-card .psh-qa-lbl {
            font-size: 0.67rem; font-weight: 750; color: #e4e4e7; letter-spacing: -0.01em;
        }

        /* Upgraded Food Preset Cards */
        #foodOverlay .preset-card {
            background: linear-gradient(180deg, rgba(255,255,255,0.048) 0%, rgba(255,255,255,0.022) 100%) !important;
            border: 1px solid rgba(255, 255, 255, 0.08) !important;
            border-radius: 18px !important; padding: 0.85rem 0.9rem !important;
            margin-bottom: 0.62rem !important;
            transition: transform 0.16s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.2s ease, background 0.2s ease;
        }
        #foodOverlay .preset-card:active {
            transform: scale(0.98); border-color: rgba(239, 68, 68, 0.45) !important;
        }
        .psh-food-name {
            font-weight: 800; font-size: 0.91rem; color: #fafafa; letter-spacing: -0.015em; line-height: 1.25;
        }
        .psh-macro-pills {
            display: flex; flex-wrap: wrap; align-items: center; gap: 0.32rem; margin-top: 0.42rem;
        }
        .psh-mpill {
            display: inline-flex; align-items: center; padding: 0.16rem 0.46rem;
            border-radius: 7px; font-size: 0.68rem; font-weight: 750; letter-spacing: 0.01em;
        }
        .psh-mpill.cal { background: rgba(239, 68, 68, 0.15); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.25); }
        .psh-mpill.p { background: rgba(52, 211, 153, 0.12); color: #6ee7b7; }
        .psh-mpill.c { background: rgba(251, 191, 36, 0.12); color: #fcd34d; }
        .psh-mpill.f { background: rgba(56, 189, 248, 0.12); color: #7dd3fc; }
        #foodOverlay .add-circle {
            width: 36px !important; height: 36px !important; border-radius: 12px !important;
            background: linear-gradient(135deg, rgba(239, 68, 68, 0.22), rgba(220, 38, 38, 0.14)) !important;
            border: 1px solid rgba(239, 68, 68, 0.42) !important;
            color: #fca5a5 !important; font-size: 1.2rem !important; font-weight: 700 !important;
            transition: transform 0.15s ease, background 0.15s ease;
        }
        #foodOverlay .add-circle:active {
            transform: scale(0.88); background: #ef4444 !important; color: #fff !important;
        }

        /* Upgraded AI Coach Full-Height Drawer */
        #mainOverlay.psh-coach-mode .sheet {
            height: 86dvh !important; max-height: 86dvh !important;
            display: flex !important; flex-direction: column !important;
            overflow: hidden !important;
            padding: 0.9rem 1rem calc(1rem + env(safe-area-inset-bottom, 0px)) !important;
        }
        #mainOverlay.psh-coach-mode #modalContent {
            display: flex; flex-direction: column; flex: 1; min-height: 0;
        }
        #mainOverlay.psh-coach-mode .coach-banner {
            background: linear-gradient(135deg, rgba(239, 68, 68, 0.16) 0%, rgba(24, 24, 30, 0.92) 65%) !important;
            border: 1px solid rgba(239, 68, 68, 0.3) !important;
            border-radius: 20px !important; padding: 0.8rem 0.9rem !important;
            margin-bottom: 0.75rem !important; flex-shrink: 0;
            box-shadow: 0 8px 24px rgba(0, 0, 0, 0.32);
        }
        #mainOverlay.psh-coach-mode .coach-icon {
            width: 42px !important; height: 42px !important; border-radius: 14px !important;
            background: linear-gradient(135deg, #ef4444 0%, #b91c1c 100%) !important;
            box-shadow: 0 6px 18px rgba(239, 68, 68, 0.42) !important;
            font-size: 1.15rem !important;
        }
        .psh-online-dot {
            display: inline-block; width: 7px; height: 7px; border-radius: 50%;
            background: #4ade80; margin-right: 4px;
            animation: pshPulseDot 2s infinite;
        }
        #mainOverlay.psh-coach-mode .chat-box {
            flex: 1 !important; min-height: 0 !important; max-height: none !important;
            overflow-y: auto !important; padding: 0.35rem 0.15rem 0.75rem !important;
            display: flex; flex-direction: column; gap: 0.65rem;
            background: transparent !important; border: none !important;
        }
        #mainOverlay.psh-coach-mode .msg-ai {
            align-self: flex-start; max-width: 88%;
            background: linear-gradient(180deg, rgba(255,255,255,0.06) 0%, rgba(255,255,255,0.03) 100%) !important;
            border: 1px solid rgba(255, 255, 255, 0.09) !important;
            border-left: 3px solid #ef4444 !important;
            border-radius: 6px 18px 18px 18px !important;
            padding: 0.78rem 0.92rem !important;
            font-size: 0.87rem !important; line-height: 1.52 !important; color: #f4f4f5 !important;
            animation: pshMsgIn 0.26s cubic-bezier(0.22, 1, 0.36, 1) both;
        }
        .psh-ai-tag {
            display: flex; align-items: center; gap: 0.3rem;
            font-size: 0.64rem; font-weight: 850; letter-spacing: 0.06em;
            color: #f87171; text-transform: uppercase; margin-bottom: 0.28rem;
        }
        #mainOverlay.psh-coach-mode .msg-user {
            align-self: flex-end; max-width: 82%;
            background: linear-gradient(135deg, #ef4444 0%, #dc2626 100%) !important;
            color: #ffffff !important; border: none !important;
            border-radius: 18px 18px 4px 18px !important;
            padding: 0.72rem 0.95rem !important;
            font-size: 0.87rem !important; font-weight: 600 !important; line-height: 1.45 !important;
            box-shadow: 0 6px 18px rgba(239, 68, 68, 0.28);
            animation: pshMsgIn 0.24s cubic-bezier(0.22, 1, 0.36, 1) both;
        }
        .psh-typing-dots { display: inline-flex; align-items: center; gap: 5px; padding: 4px 2px; }
        .psh-typing-dots span {
            width: 7px; height: 7px; border-radius: 50%; background: #f87171;
            animation: pshTypingBounce 1.2s infinite ease-in-out;
        }
        .psh-typing-dots span:nth-child(2) { animation-delay: 0.16s; }
        .psh-typing-dots span:nth-child(3) { animation-delay: 0.32s; }

        #mainOverlay.psh-coach-mode .chips-scroll {
            flex-shrink: 0; margin-bottom: 0.65rem !important; gap: 0.45rem !important;
        }
        #mainOverlay.psh-coach-mode .chip-btn {
            background: rgba(239, 68, 68, 0.09) !important;
            border: 1px solid rgba(239, 68, 68, 0.26) !important;
            color: #f4f4f5 !important; border-radius: 999px !important;
            padding: 0.45rem 0.85rem !important; font-size: 0.75rem !important; font-weight: 700 !important;
            transition: transform 0.15s ease, background 0.2s ease, border-color 0.2s ease;
        }
        #mainOverlay.psh-coach-mode .chip-btn:active {
            transform: scale(0.94); background: rgba(239, 68, 68, 0.24) !important;
        }
        .psh-coach-composer {
            display: flex; align-items: center; gap: 0.5rem; flex-shrink: 0;
            background: rgba(255, 255, 255, 0.05);
            border: 1px solid rgba(255, 255, 255, 0.11);
            border-radius: 20px; padding: 0.36rem 0.38rem 0.36rem 0.85rem;
            transition: border-color 0.2s ease, box-shadow 0.2s ease;
        }
        .psh-coach-composer:focus-within {
            border-color: rgba(239, 68, 68, 0.6);
            box-shadow: 0 0 0 3px rgba(239, 68, 68, 0.15);
        }
        .psh-coach-composer #coachInp {
            flex: 1; background: transparent !important; border: none !important;
            box-shadow: none !important; padding: 0.45rem 0 !important;
            color: #fafafa !important; font-size: 0.88rem !important; outline: none !important;
        }
        #mainOverlay.psh-coach-mode #btnSendCoach {
            width: 40px !important; min-width: 40px !important; height: 40px !important;
            border-radius: 14px !important;
            background: linear-gradient(135deg, #ef4444 0%, #dc2626 100%) !important;
            color: #ffffff !important; border: none !important;
            box-shadow: 0 4px 14px rgba(239, 68, 68, 0.38) !important;
            transition: transform 0.15s ease;
        }
        #mainOverlay.psh-coach-mode #btnSendCoach:active { transform: scale(0.92); }

        /* Single-Device / Single-Tab Lock Overlay */
        #pshSessionLockOverlay {
            position: fixed; inset: 0; z-index: 99999; display: none;
            align-items: center; justify-content: center; padding: 1.5rem;
            background: rgba(6, 6, 9, 0.9); backdrop-filter: blur(14px);
            -webkit-backdrop-filter: blur(14px); animation: pshFadeIn 0.2s ease-out;
        }
        #pshSessionLockOverlay.open { display: flex; }
        .psh-lock-card {
            width: 100%; max-width: 340px; text-align: center;
            background: linear-gradient(180deg, #18181f 0%, #101015 100%);
            border: 1px solid rgba(239, 68, 68, 0.32); border-radius: 24px;
            padding: 1.6rem 1.35rem; box-shadow: 0 20px 50px rgba(0, 0, 0, 0.7);
            animation: pshSheetUp 0.28s cubic-bezier(0.22, 1, 0.36, 1);
        }
        .tab-link, .fab { transition: transform 0.16s cubic-bezier(0.22, 1, 0.36, 1), color 0.2s ease; }
        .tab-link:active, .fab:active { transform: scale(0.92); }
    </style>
</head>
<body>

    <div id="pshWelcomeOverlay" role="dialog" aria-modal="true" aria-labelledby="pshWelcomeHeading">
        <div class="psh-welcome-bg" aria-hidden="true">
            <div class="psh-welcome-glow-top"></div>
            <div class="psh-welcome-glow-bottom"></div>
            <div class="psh-welcome-grid-bg"></div>
        </div>
        <div class="psh-welcome-shell">
            <div class="psh-welcome-topbar">
                <div class="psh-welcome-brand">
                    <div class="psh-welcome-logo-mark" aria-hidden="true">
                        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#ffffff" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">
                            <path d="M12 2c.5 3.8 4 5.6 4 10a4 4 0 1 1-8 0c0-1.6.7-3.1 1.6-4.2.2 1.2.9 2.1 1.9 2.5-.3-2.6.1-5.6.5-8.3Z"></path>
                            <path d="M8.5 19.5h7"></path>
                        </svg>
                    </div>
                    <div class="psh-welcome-brand-text">
                        <div class="psh-welcome-brand-name">PSH <span>Diet</span></div>
                        <div class="psh-welcome-brand-sub">AI Nutrition Tracker</div>
                    </div>
                </div>
                <button type="button" id="pshWelcomeSkipBtn" class="psh-welcome-skip-btn" aria-label="Skip welcome screen">Skip</button>
            </div>

            <div class="psh-welcome-hero">
                <div class="psh-welcome-eyebrow">
                    <span class="psh-welcome-eyebrow-dot" aria-hidden="true"></span>
                    Built for Gym &amp; Performance
                </div>
                <h1 id="pshWelcomeHeading" class="psh-welcome-title">
                    Eat Smarter.<br>
                    Track Better.<br>
                    <span class="psh-welcome-title-accent">Build Stronger.</span>
                </h1>
                <p class="psh-welcome-desc">
                    Your daily nutrition command center to effortlessly track <strong>calories</strong>, <strong>protein</strong>, <strong>carbohydrates</strong>, and <strong>fats</strong>—so every meal moves you closer to your goal.
                </p>
            </div>

            <div class="psh-welcome-features" aria-label="Key features">
                <div class="psh-welcome-feat">
                    <div class="psh-welcome-feat-icon" aria-hidden="true">
                        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
                            <path d="M4 7V5a1 1 0 0 1 1-1h2"></path>
                            <path d="M17 4h2a1 1 0 0 1 1 1v2"></path>
                            <path d="M20 17v2a1 1 0 0 1-1 1h-2"></path>
                            <path d="M7 20H5a1 1 0 0 1-1-1v-2"></path>
                            <circle cx="12" cy="12" r="3"></circle>
                            <path d="M7 12h2"></path>
                            <path d="M15 12h2"></path>
                        </svg>
                    </div>
                    <div class="psh-welcome-feat-title">AI Food Scanner</div>
                    <div class="psh-welcome-feat-desc">Scan meals and estimate nutritional values.</div>
                </div>

                <div class="psh-welcome-feat">
                    <div class="psh-welcome-feat-icon" aria-hidden="true">
                        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
                            <path d="M12 2a10 10 0 1 0 10 10"></path>
                            <path d="M12 6v6l4 2"></path>
                            <path d="M18 2v4h4"></path>
                        </svg>
                    </div>
                    <div class="psh-welcome-feat-title">Smart Nutrition Tracking</div>
                    <div class="psh-welcome-feat-desc">Monitor daily calories and macros.</div>
                </div>

                <div class="psh-welcome-feat">
                    <div class="psh-welcome-feat-icon" aria-hidden="true">
                        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
                            <path d="M12 3l1.8 4.2L18 9l-4.2 1.8L12 15l-1.8-4.2L6 9l4.2-1.8L12 3z"></path>
                            <path d="M19 15l.9 2.1L22 18l-2.1.9L19 21l-.9-2.1L16 18l2.1-.9L19 15z"></path>
                        </svg>
                    </div>
                    <div class="psh-welcome-feat-title">AI Coach</div>
                    <div class="psh-welcome-feat-desc">Get useful nutrition guidance.</div>
                </div>

                <div class="psh-welcome-feat">
                    <div class="psh-welcome-feat-icon" aria-hidden="true">
                        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
                            <rect x="3" y="4" width="18" height="17" rx="3"></rect>
                            <path d="M8 2v4"></path>
                            <path d="M16 2v4"></path>
                            <path d="M3 10h18"></path>
                            <path d="M8 14h3"></path>
                            <path d="M13 14h3"></path>
                            <path d="M8 17h5"></path>
                        </svg>
                    </div>
                    <div class="psh-welcome-feat-title">Food History</div>
                    <div class="psh-welcome-feat-desc">Review previously tracked meals.</div>
                </div>
            </div>

            <div class="psh-welcome-cta-wrap">
                <button type="button" id="pshWelcomeStartBtn" class="psh-welcome-cta-btn">
                    <span>Get Started</span>
                    <span class="psh-welcome-cta-arrow" aria-hidden="true">
                        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round">
                            <line x1="5" y1="12" x2="19" y2="12"></line>
                            <polyline points="12 5 19 12 12 19"></polyline>
                        </svg>
                    </span>
                </button>
                <div class="psh-welcome-foot">
                    <span>Built by <strong>prksh.fitness</strong></span>
                </div>
            </div>
        </div>
    </div>
    <script>
        // Prevent any first-frame flash for returning visitors while keeping first-visit instant.
        (function() {
            var ov = document.getElementById('pshWelcomeOverlay');
            if (!ov) return;
            var seen = false;
            try { seen = window.localStorage.getItem('pshdiet_welcome_completed') === 'true'; } catch (e) {}
            if (seen) {
                ov.classList.add('psh-welcome-hidden');
                ov.setAttribute('aria-hidden', 'true');
            } else {
                document.body.classList.add('psh-welcome-open');
            }
        })();
    </script>

    <div id="toast">Saved!</div>
    <input type="file" id="camInput" accept="image/*" capture="environment">
    <input type="file" id="galleryInput" accept="image/*">

    <div id="setupScreen">
        <div class="psh-setup-bg" aria-hidden="true">
            <div class="psh-setup-glow-top"></div>
            <div class="psh-setup-glow-bottom"></div>
            <div class="psh-setup-grid-bg"></div>
        </div>
        <div class="setup-card psh-setup-card">
            <div class="psh-setup-header">
                <div class="psh-setup-badge-row">
                    <div class="psh-setup-logo" aria-hidden="true">
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
                            <path d="M12 2c.5 3.8 4 5.6 4 10a4 4 0 1 1-8 0c0-1.6.7-3.1 1.6-4.2.2 1.2.9 2.1 1.9 2.5-.3-2.6.1-5.6.5-8.3Z"></path>
                            <path d="M8.5 19.5h7"></path>
                        </svg>
                    </div>
                    <span class="psh-setup-eyebrow">Transformation Setup</span>
                </div>
                <h2 class="psh-setup-title">Personalize Your Plan</h2>
                <p class="psh-setup-sub">Set your name, goal, and target date to generate your daily calorie &amp; macro roadmap.</p>
            </div>

            <div class="psh-setup-field">
                <label class="field-lbl psh-setup-lbl" for="inpName">Your Name</label>
                <div class="psh-input-wrap">
                    <span class="psh-input-icon" aria-hidden="true">
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                            <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"></path>
                            <circle cx="12" cy="7" r="4"></circle>
                        </svg>
                    </span>
                    <input type="text" id="inpName" class="field-inp psh-setup-inp psh-has-icon" placeholder="e.g. Om Prakash" autocomplete="name">
                </div>
            </div>

            <div class="psh-setup-field">
                <label class="field-lbl psh-setup-lbl">Select Your Goal</label>
                <div class="mode-grid psh-mode-grid">
                    <div class="mode-opt psh-mode-opt active" data-mode="bulk" role="button" tabindex="0">
                        <span class="psh-mode-check" aria-hidden="true"></span>
                        <div class="psh-mode-icon" aria-hidden="true">
                            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                                <path d="M6.5 6.5v11"></path>
                                <path d="M17.5 6.5v11"></path>
                                <path d="M3.5 9v6"></path>
                                <path d="M20.5 9v6"></path>
                                <path d="M6.5 12h11"></path>
                            </svg>
                        </div>
                        <div class="psh-mode-name">Bulk</div>
                        <div class="psh-mode-sub">Gain Muscle</div>
                    </div>
                    <div class="mode-opt psh-mode-opt" data-mode="cut" role="button" tabindex="0">
                        <span class="psh-mode-check" aria-hidden="true"></span>
                        <div class="psh-mode-icon" aria-hidden="true">
                            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                                <path d="M12 2c.5 3.8 4 5.6 4 10a4 4 0 1 1-8 0c0-1.6.7-3.1 1.6-4.2.2 1.2.9 2.1 1.9 2.5-.3-2.6.1-5.6.5-8.3Z"></path>
                            </svg>
                        </div>
                        <div class="psh-mode-name">Cut</div>
                        <div class="psh-mode-sub">Lose Fat</div>
                    </div>
                    <div class="mode-opt psh-mode-opt" data-mode="maintain" role="button" tabindex="0">
                        <span class="psh-mode-check" aria-hidden="true"></span>
                        <div class="psh-mode-icon" aria-hidden="true">
                            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                                <path d="M12 3v18"></path>
                                <path d="M5 7h14"></path>
                                <path d="M7 7l-3 7h6l-3-7Z"></path>
                                <path d="M17 7l-3 7h6l-3-7Z"></path>
                            </svg>
                        </div>
                        <div class="psh-mode-name">Maintain</div>
                        <div class="psh-mode-sub">Recomp</div>
                    </div>
                </div>
            </div>

            <div class="psh-setup-row">
                <div class="psh-setup-field">
                    <label class="field-lbl psh-setup-lbl" for="inpHeight">Height</label>
                    <div class="psh-input-wrap">
                        <input type="number" id="inpHeight" class="field-inp psh-setup-inp psh-has-unit" placeholder="175" inputmode="decimal">
                        <span class="psh-input-unit">cm</span>
                    </div>
                </div>
                <div class="psh-setup-field">
                    <label class="field-lbl psh-setup-lbl" for="inpWeight">Current Weight</label>
                    <div class="psh-input-wrap">
                        <input type="number" id="inpWeight" class="field-inp psh-setup-inp psh-has-unit" placeholder="70" inputmode="decimal">
                        <span class="psh-input-unit">kg</span>
                    </div>
                </div>
            </div>

            <div id="bmiBox" class="psh-bmi-card" style="display:none;">
                <div class="psh-bmi-top">
                    <div>
                        <div class="psh-bmi-kicker">Calculated BMI</div>
                        <div class="psh-bmi-val" id="bmiPreviewVal">0.0</div>
                    </div>
                    <div class="psh-bmi-pill" id="bmiPreviewStatus">Healthy Weight</div>
                </div>
                <div class="psh-bmi-bar" aria-hidden="true">
                    <div class="psh-bmi-seg psh-bmi-under"></div>
                    <div class="psh-bmi-seg psh-bmi-ok"></div>
                    <div class="psh-bmi-seg psh-bmi-over"></div>
                    <div class="psh-bmi-seg psh-bmi-obese"></div>
                </div>
                <div class="psh-bmi-labels" aria-hidden="true">
                    <span>&lt;18.5</span>
                    <span>18.5–25</span>
                    <span>25–30</span>
                    <span>30+</span>
                </div>
            </div>

            <div class="psh-setup-row">
                <div class="psh-setup-field">
                    <label class="field-lbl psh-setup-lbl" for="inpGoalWeight">Goal Weight</label>
                    <div class="psh-input-wrap">
                        <input type="number" id="inpGoalWeight" class="field-inp psh-setup-inp psh-has-unit" placeholder="73.5" inputmode="decimal">
                        <span class="psh-input-unit">kg</span>
                    </div>
                </div>
                <div class="psh-setup-field">
                    <label class="field-lbl psh-setup-lbl" for="inpTargetDate">Target Date</label>
                    <div class="psh-input-wrap">
                        <input type="date" id="inpTargetDate" class="field-inp psh-setup-inp psh-date-inp">
                    </div>
                </div>
            </div>

            <button type="button" id="btnSaveSetup" class="btn-primary psh-setup-cta">
                <span>Build My Plan</span>
                <span class="psh-setup-cta-arrow" aria-hidden="true">
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round">
                        <line x1="5" y1="12" x2="19" y2="12"></line>
                        <polyline points="12 5 19 12 12 19"></polyline>
                    </svg>
                </span>
            </button>
            <div class="psh-setup-note">Saved securely on your device • Edit anytime</div>
        </div>
    </div>

    <header class="app-header">
        <div class="header-inner">
            <button type="button" id="btnOpenCoach" class="btn-coach"><span style="color:var(--red); font-size:1rem;">✦</span> AI Coach</button>
            <div class="header-badges">
                <div class="pill-badge" id="btnModeBadge" style="color:var(--red);">👑 <span id="lblMode">BULK</span></div>
                <div class="pill-badge">🔥 <span id="lblStreak">1</span></div>
                <button type="button" id="btnInstallApk" class="psh-install-pill" title="Install PSH Diet Android App" aria-label="Install PSH Diet App"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path><polyline points="7 10 12 15 17 10"></polyline><line x1="12" y1="15" x2="12" y2="3"></line></svg><span>Install</span></button>
                <button type="button" id="btnHeaderLogout" class="pill-badge" title="Log Out" aria-label="Log Out" style="display:none; cursor:pointer; background:rgba(239,68,68,0.12); border:1px solid rgba(239,68,68,0.32); color:#fca5a5; padding:0.34rem 0.55rem;"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"></path><polyline points="16 17 21 12 16 7"></polyline><line x1="21" y1="12" x2="9" y2="12"></line></svg></button>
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
                <button type="button" id="btnFooterRate" class="psh-rate-pill"><span class="psh-rate-star-ic" aria-hidden="true">★</span><span>Rate App</span></button>
            </div>
        </div>
    </main>

    <section id="pageHistory" class="page">
        <div class="main-wrap">
            <div class="sec-header" style="margin-top:0.2rem;"><h2>Progress & History</h2><span class="sec-link" id="btnResetAll" style="color:var(--red);">Reset All</span></div>
            <p style="font-size:0.8rem; color:var(--muted); margin-bottom:1rem;">Everyday breakdown of your scanned and logged meals.</p>
            <div id="historyList"></div>
            <div id="pshAccountCard" class="panel" style="display:none; margin-top:1rem; margin-bottom:0.85rem; padding:0.95rem 1rem;">
                <div style="display:flex; align-items:center; justify-content:space-between; gap:0.75rem;">
                    <div style="min-width:0;">
                        <div style="font-size:0.68rem; font-weight:800; text-transform:uppercase; letter-spacing:0.08em; color:#fca5a5;">Signed-In Account</div>
                        <div id="pshAccName" style="font-size:0.95rem; font-weight:800; color:#fafafa; margin-top:2px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">Athlete</div>
                        <div id="pshAccEmail" style="font-size:0.75rem; color:var(--muted); white-space:nowrap; overflow:hidden; text-overflow:ellipsis;"></div>
                    </div>
                    <button type="button" id="btnPshLogout" style="flex-shrink:0; padding:0.52rem 0.9rem; border-radius:10px; border:1px solid rgba(239,68,68,0.42); background:rgba(239,68,68,0.12); color:#fca5a5; font-size:0.78rem; font-weight:800; cursor:pointer;">Log Out</button>
                </div>
            </div>
            <div class="psh-fb-card">
                <div>
                    <div class="psh-fb-card-title">Enjoying PSH Diet?</div>
                    <div class="psh-fb-card-sub">Rate your experience or suggest a feature for the gym.</div>
                </div>
                <button type="button" id="btnHistoryRate" class="psh-fb-card-btn">★ Rate App</button>
            </div>
        </div>
    </section>

    <nav class="bottom-bar">
        <a href="javascript:void(0)" class="tab-link active" id="navTracker"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"></path></svg><span>Tracker</span></a>
        <a href="javascript:void(0)" class="tab-link" id="navFasting"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><polyline points="12 6 12 12 16 14"></polyline></svg><span>Fasting</span></a>
        <div class="scan-fab" id="fabCamera"><svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"></path><circle cx="12" cy="13" r="4"></circle></svg></div>
        <a href="javascript:void(0)" class="tab-link" id="navRecipes"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 8h1a4 4 0 0 1 0 8h-1"></path><path d="M2 8h16v9a4 4 0 0 1-4 4H6a4 4 0 0 1-4-4V8z"></path></svg><span>Recipes</span></a>
        <a href="javascript:void(0)" class="tab-link" id="navProgress"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><path d="M8 14s1.5 2 4 2 4-2 4-2"></path></svg><span>Progress</span></a>
    </nav>

    <div class="overlay" id="foodOverlay">
        <div class="sheet">
            <div class="psh-sheet-handle"></div>
            <div class="psh-logger-head">
                <div class="psh-logger-title">
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#ef4444" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2v20M17 5H9.5a3.5 3.5 0 0 0 0 7h5a3.5 3.5 0 0 1 0 7H6"></path></svg>
                    Log Food
                </div>
                <div class="psh-quota-pill" id="pshFoodQuotaPill">⚡ AI Ready</div>
            </div>
            <div class="search-bar">
                <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="#a1a1aa" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;"><circle cx="11" cy="11" r="8"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line></svg>
                <input type="text" id="foodSearch" placeholder="Search any food (e.g. Rajma Chawal, Oats)...">
                <button type="button" id="btnSearchGo">✦ AI Find</button>
                <button type="button" id="btnClearSearch" style="display:none; background:none; border:none; color:var(--muted); font-size:1.25rem; cursor:pointer; padding:0 0.2rem;">&times;</button>
            </div>
            <div class="tabs-row">
                <div class="tab-opt active" data-tab="forYou">For You</div>
                <div class="tab-opt" data-tab="manual">Manual</div>
                <div class="tab-opt" data-tab="history">History</div>
                <div class="tab-opt" data-tab="myFood">My Food</div>
            </div>
            <div class="quick-actions">
                <div class="qa-card" id="qaScan"><span class="psh-qa-ico"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"></path><circle cx="12" cy="13" r="4"></circle></svg></span><span class="psh-qa-lbl">Camera</span></div>
                <div class="qa-card" id="qaGallery"><span class="psh-qa-ico"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2" ry="2"></rect><circle cx="8.5" cy="8.5" r="1.5"></circle><polyline points="21 15 16 10 5 21"></polyline></svg></span><span class="psh-qa-lbl">Gallery</span></div>
                <div class="qa-card" id="qaManual"><span class="psh-qa-ico"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"></path><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"></path></svg></span><span class="psh-qa-lbl">Manual</span></div>
                <div class="qa-card" id="qaSay"><span class="psh-qa-ico"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M12 1a3 3 0 0 0-3 3v8a3 3 0 0 0 6 0V4a3 3 0 0 0-3-3z"></path><path d="M19 10v2a7 7 0 0 1-14 0v-2"></path><line x1="12" y1="19" x2="12" y2="23"></line><line x1="8" y1="23" x2="16" y2="23"></line></svg></span><span class="psh-qa-lbl">Describe</span></div>
                <div class="qa-card" id="qaBarcode"><span class="psh-qa-ico"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M3 5v14M8 5v14M12 5v14M17 5v14M21 5v14"></path></svg></span><span class="psh-qa-lbl">Label</span></div>
            </div>
            <div id="sheetListArea"></div>
        </div>
    </div>

    <div id="pshSessionLockOverlay" role="dialog" aria-modal="true">
        <div class="psh-lock-card">
            <div style="width:46px;height:46px;margin:0 auto 0.85rem;border-radius:15px;background:rgba(239,68,68,0.16);border:1px solid rgba(239,68,68,0.35);display:flex;align-items:center;justify-content:center;color:#f87171;">
                <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
            </div>
            <h3 style="margin:0 0 0.45rem;font-size:1.05rem;font-weight:850;color:#fafafa;">Active in Another Tab</h3>
            <p style="margin:0 0 1.15rem;font-size:0.8rem;line-height:1.5;color:#a1a1aa;">PSH Diet stays active in one window at a time to keep your meals synced and protect daily AI limits.</p>
            <button type="button" id="btnPshClaimSession" class="btn-primary">Use PSH Diet Here</button>
        </div>
    </div>


    <div id="pshFeedbackOverlay" role="dialog" aria-modal="true" aria-labelledby="pshFbHeading">
        <div class="sheet">
            <div style="width:40px; height:4px; background:#3f3f46; border-radius:4px; margin:0 auto 1rem;"></div>
            <div class="psh-fb-head">
                <h3 id="pshFbHeading" class="psh-fb-title">Rate PSH Diet</h3>
                <button type="button" id="btnCloseFeedback" class="psh-fb-close" aria-label="Close feedback">&times;</button>
            </div>
            <p class="psh-fb-sub">Your feedback goes straight to the PSH Diet team and helps us improve the app.</p>
            <div class="psh-stars-row" id="pshStarsRow" role="radiogroup" aria-label="Star rating">
                <button type="button" class="psh-star-btn" data-star="1" aria-label="1 star"><svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"></polygon></svg></button>
                <button type="button" class="psh-star-btn" data-star="2" aria-label="2 stars"><svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"></polygon></svg></button>
                <button type="button" class="psh-star-btn" data-star="3" aria-label="3 stars"><svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"></polygon></svg></button>
                <button type="button" class="psh-star-btn" data-star="4" aria-label="4 stars"><svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"></polygon></svg></button>
                <button type="button" class="psh-star-btn" data-star="5" aria-label="5 stars"><svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"></polygon></svg></button>
            </div>
            <div id="pshRatingLabel" class="psh-rating-label">Tap a star to rate</div>
            <div class="psh-fb-tags" id="pshFbTags">
                <button type="button" class="psh-fb-tag" data-tag="AI Scanner">AI Scanner</button>
                <button type="button" class="psh-fb-tag" data-tag="UI / Design">UI / Design</button>
                <button type="button" class="psh-fb-tag" data-tag="AI Coach">AI Coach</button>
                <button type="button" class="psh-fb-tag" data-tag="Macro Tracking">Macro Tracking</button>
                <button type="button" class="psh-fb-tag" data-tag="Feature Request">Feature Request</button>
            </div>
            <textarea id="pshFbComment" class="psh-fb-textarea" maxlength="1000" placeholder="Optional: Tell us what you love or what we should improve..."></textarea>
            <button type="button" id="btnSubmitFeedback" class="btn-primary">Submit Feedback</button>
            <div id="pshFbStatus" class="psh-fb-status"></div>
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
        window.PSH_API_BASE = (window.location && window.location.hostname === 'appassets.androidplatform.net')
            ? 'https://psh-diet.onrender.com'
            : '';
        // When running offline-first inside the Android APK, silently wake Render in the background for AI features.
        if (window.PSH_API_BASE && navigator.onLine) {
            try { fetch(window.PSH_API_BASE + '/manifest.json', { mode: 'no-cors' }).catch(function() {}); } catch (e) {}
        }
    </script>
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

            function getPshDeviceId() {
                var id = '';
                try { id = localStorage.getItem('pshdiet_device_id') || ''; } catch (e) {}
                if (!id) {
                    id = 'dev_' + Math.random().toString(36).slice(2, 10) + Date.now().toString(36);
                    try { localStorage.setItem('pshdiet_device_id', id); } catch (e) {}
                }
                return id;
            }
            var PSH_DEVICE_ID = getPshDeviceId();
            var PSH_SESSION_ID = 'ses_' + Math.random().toString(36).slice(2, 10) + Date.now().toString(36);
            var pshSyncTimer = null;
            var pshLastQuota = null;

            function updateQuotaPills(q) {
                if (!q || typeof q.remaining !== 'number') return;
                pshLastQuota = q;
                var txt = '⚡ ' + q.remaining + '/' + q.limit + ' AI left';
                ['pshFoodQuotaPill', 'pshCoachQuotaPill'].forEach(function(id) {
                    var el = document.getElementById(id);
                    if (!el) return;
                    el.innerText = txt;
                    el.classList.remove('low', 'empty');
                    if (q.remaining <= 0) el.classList.add('empty');
                    else if (q.remaining <= 5) el.classList.add('low');
                });
            }

            async function refreshAiQuota() {
                if (!navigator.onLine) return;
                try {
                    var r = await fetch((window.PSH_API_BASE || '') + '/api/ai_quota', {
                        headers: { 'X-PSH-Device-Id': PSH_DEVICE_ID, 'X-PSH-Session-Id': PSH_SESSION_ID }
                    });
                    if (r.ok) {
                        var d = await r.json();
                        if (d && d.quota) updateQuotaPills(d.quota);
                    }
                } catch (e) {}
            }

            function scheduleDeviceSync() {
                if (!navigator.onLine) return;
                clearTimeout(pshSyncTimer);
                pshSyncTimer = setTimeout(function() {
                    try {
                        fetch((window.PSH_API_BASE || '') + '/api/device_sync', {
                            method: 'POST',
                            headers: {
                                'Content-Type': 'application/json',
                                'X-PSH-Device-Id': PSH_DEVICE_ID,
                                'X-PSH-Session-Id': PSH_SESSION_ID
                            },
                            body: JSON.stringify({
                                profile: profile,
                                historyData: historyData,
                                customFoods: customFoods
                            })
                        }).catch(function() {});
                    } catch (e) {}
                }, 700);
            }

            async function pullDeviceSyncOnBoot() {
                if (!navigator.onLine) return;
                try {
                    var r = await fetch((window.PSH_API_BASE || '') + '/api/device_sync', {
                        headers: { 'X-PSH-Device-Id': PSH_DEVICE_ID, 'X-PSH-Session-Id': PSH_SESSION_ID }
                    });
                    if (!r.ok) return;
                    var d = await r.json();
                    if (d && d.quota) updateQuotaPills(d.quota);
                    if (d && d.synced && d.payload) {
                        var localUpdated = Number(localStorage.getItem('pshdiet_updated_at') || 0);
                        var remoteUpdated = Number(d.updatedAt || 0);
                        if ((!profile || !profile.name) || remoteUpdated > localUpdated) {
                            if (d.payload.profile) profile = d.payload.profile;
                            if (d.payload.historyData && typeof d.payload.historyData === 'object') historyData = d.payload.historyData;
                            if (Array.isArray(d.payload.customFoods)) customFoods = d.payload.customFoods;
                            ensureDay(activeDate);
                            localStorage.setItem('pshdiet_profile', JSON.stringify(profile));
                            localStorage.setItem('pshdiet_history', JSON.stringify(historyData));
                            localStorage.setItem('pshdiet_custom_foods', JSON.stringify(customFoods));
                            localStorage.setItem('pshdiet_updated_at', String(remoteUpdated || Date.now()));
                            if (profile && profile.name) {
                                document.getElementById('setupScreen').style.display = 'none';
                                renderWeekBar();
                                renderDashboard();
                            }
                        }
                    }
                } catch (e) {}
            }

            // Single-tab / single-device guard to prevent multi-tab API spam
            (function setupSingleSessionGuard() {
                var lockEl = document.getElementById('pshSessionLockOverlay');
                var claimBtn = document.getElementById('btnPshClaimSession');
                var ch = typeof BroadcastChannel !== 'undefined' ? new BroadcastChannel('psh_diet_single_session') : null;

                function claimHere() {
                    if (lockEl) lockEl.classList.remove('open');
                    if (ch) { try { ch.postMessage({ type: 'claim', sessionId: PSH_SESSION_ID }); } catch (e) {} }
                    if (navigator.onLine) {
                        fetch((window.PSH_API_BASE || '') + '/api/session_claim', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json', 'X-PSH-Device-Id': PSH_DEVICE_ID, 'X-PSH-Session-Id': PSH_SESSION_ID },
                            body: JSON.stringify({ sessionId: PSH_SESSION_ID })
                        }).catch(function() {});
                    }
                }
                if (ch) {
                    ch.onmessage = function(ev) {
                        if (ev && ev.data && ev.data.type === 'claim' && ev.data.sessionId !== PSH_SESSION_ID) {
                            if (lockEl) lockEl.classList.add('open');
                        }
                    };
                }
                if (claimBtn) claimBtn.addEventListener('click', function() {
                    claimHere();
                    pullDeviceSyncOnBoot();
                });
                claimHere();
            })();

            function persist() {
                var nowTs = Date.now();
                localStorage.setItem('pshdiet_profile', JSON.stringify(profile));
                localStorage.setItem('pshdiet_history', JSON.stringify(historyData));
                localStorage.setItem('pshdiet_custom_foods', JSON.stringify(customFoods));
                localStorage.setItem('pshdiet_updated_at', String(nowTs));
                scheduleDeviceSync();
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
                    options = options || {};
                    options.headers = Object.assign({}, options.headers || {}, {
                        'X-PSH-Device-Id': PSH_DEVICE_ID,
                        'X-PSH-Session-Id': PSH_SESSION_ID
                    });
                    var res = await fetch(url, options);
                    clearTimeout(timer);
                    updateNetStatus();
                    try {
                        var cloned = res.clone();
                        cloned.json().then(function(d) {
                            if (d && d.quota) updateQuotaPills(d.quota);
                        }).catch(function() {});
                    } catch (e) {}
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
                var name = document.getElementById('inpName').value.trim() || 'Athlete';
                var h = Number(document.getElementById('inpHeight').value);
                var w = Number(document.getElementById('inpWeight').value);
                var gw = Number(document.getElementById('inpGoalWeight').value);
                var tDate = document.getElementById('inpTargetDate').value;
                if (!h || !w || !gw || !tDate) {
                    toast('Please fill all fields including target date');
                    return;
                }
                var bmi = Number((w / ((h / 100) * (h / 100))).toFixed(1));
                var cal = Math.round(w * 32) + (goalMode === 'bulk' ? 450 : goalMode === 'cut' ? -450 : 0);
                var prot = Math.round(gw * 2.0);
                var fat = Math.round((cal * 0.25) / 9);
                var carb = Math.max(50, Math.round((cal - prot * 4 - fat * 9) / 4));
                profile = {
                    name: name, goalMode: goalMode, height: h, weight: w, goalWeight: gw,
                    targetDate: tDate, bmi: bmi, goalCal: Math.max(1200, cal),
                    protGoal: prot, carbGoal: carb, fatGoal: fat
                };
                persist();
                document.getElementById('setupScreen').style.display = 'none';
                renderWeekBar();
                renderDashboard();
                toast('Welcome ' + name + '! Plan ready.');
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
            document.getElementById('navProgress').addEventListener('click', function() { showPage('pageHistory', 'navProgress'); });
            document.getElementById('navRecipes').addEventListener('click', function() { openFoodSheet('forYou'); });
            document.getElementById('navFasting').addEventListener('click', openWorkoutSheet);
            document.getElementById('fabCamera').addEventListener('click', triggerCameraPicker);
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
            document.getElementById('qaScan').addEventListener('click', function() { closeFoodSheet(); triggerCameraPicker(); });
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
                        var res = await safeFetch((window.PSH_API_BASE || '') + '/parse_text_food', {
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
                area.classList.remove('psh-tab-swap');
                void area.offsetWidth;
                area.classList.add('psh-tab-swap');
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
                    return '<div class="preset-card" data-pidx="' + i + '"><div style="flex:1; cursor:pointer; min-width:0;"><div class="psh-food-name">' + item.name + '</div><div class="psh-macro-pills"><span class="psh-mpill cal">' + item.calories + ' kcal</span><span class="psh-mpill p">P ' + item.protein + 'g</span><span class="psh-mpill c">C ' + item.carbs + 'g</span><span class="psh-mpill f">F ' + item.fats + 'g</span></div></div><button type="button" class="add-circle" aria-label="Add food">+</button></div>';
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
                var ov = document.getElementById('mainOverlay');
                ov.classList.remove('psh-coach-mode');
                ov.style.display = 'flex';
                document.getElementById('modalHeadTitle').innerText = title;
                document.getElementById('modalSpinner').style.display = showSpinner ? 'block' : 'none';
                document.getElementById('modalContent').innerHTML = '';
            }
            function closeModal() {
                var ov = document.getElementById('mainOverlay');
                ov.style.display = 'none';
                ov.classList.remove('psh-coach-mode');
            }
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
                    var res = await safeFetch((window.PSH_API_BASE || '') + '/parse_text_food', {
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
                    safeFetch((window.PSH_API_BASE || '') + '/scan_food', {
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
                    if (m.role === 'typing') return '<div class="msg-ai"><div class="psh-ai-tag">✦ PSH AI</div><div class="psh-typing-dots"><span></span><span></span><span></span></div></div>';
                    return '<div class="msg-ai"><div class="psh-ai-tag">✦ PSH AI</div>' + formatReply(m.text) + '</div>';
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
                    var res = await safeFetch((window.PSH_API_BASE || '') + '/coach_chat', {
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
                    chatHistory.push({ role: 'ai', text: data.reply || data.error || 'Could not generate a response.' });
                    drawChat();
                } catch (err) {
                    chatHistory = chatHistory.filter(function(m) { return m.role !== 'typing'; });
                    chatHistory.push({ role: 'ai', text: '⚠️ **Slow or offline internet connection.** Please check your network and retry.' });
                    drawChat();
                }
            }
            document.getElementById('btnOpenCoach').addEventListener('click', function() {
                openModal('✦ PSH Diet AI Coach', false);
                document.getElementById('mainOverlay').classList.add('psh-coach-mode');
                if (!chatHistory.length) {
                    var nm = profile ? profile.name : 'Athlete';
                    var md = profile ? (profile.goalMode || 'bulk').toUpperCase() : 'BULK';
                    var cl = profile ? profile.goalCal : 0;
                    chatHistory.push({ role: 'ai', text: 'Hey **' + nm + '**! I’m your PSH nutrition assistant. Ask me about your meals, food choices or nutrition today.' });
                }
                document.getElementById('modalContent').innerHTML = '<div class="coach-banner"><div class="coach-icon">✦</div><div style="min-width:0;"><div style="font-weight:850; font-size:0.96rem; color:#fafafa;">PSH AI Coach</div><div style="font-size:0.72rem; color:#a1a1aa; margin-top:2px;"><span class="psh-online-dot"></span>Online • Concise nutrition help</div></div><div class="psh-quota-pill" id="pshCoachQuotaPill" style="margin-left:auto;">⚡ AI Ready</div></div><div class="chat-box" id="chatStream"></div><div style="font-size:0.66rem; color:#a1a1aa; font-weight:800; letter-spacing:.09em; margin:0 0 .4rem .15rem; flex-shrink:0;">QUICK ASK</div><div class="chips-scroll" id="coachChips"><button type="button" class="chip-btn" data-q="Give me a quick summary of my meals today.">Today’s meals</button><button type="button" class="chip-btn" data-q="Suggest a high-protein meal idea.">High-protein meal</button><button type="button" class="chip-btn" data-q="How much protein should I eat next?">Protein check</button><button type="button" class="chip-btn" data-q="Suggest a quick pre-workout snack.">Pre-workout</button></div><div class="psh-coach-composer"><input type="text" id="coachInp" placeholder="Ask your coach anything..." autocomplete="off"><button type="button" id="btnSendCoach" aria-label="Send message">Send</button></div>';
                if (pshLastQuota) updateQuotaPills(pshLastQuota);
                refreshAiQuota();
                drawChat();
                document.getElementById('coachChips').addEventListener('click', function(e) {
                    var c = e.target.closest('[data-q]');
                    if (c) sendChat(c.dataset.q);
                });
                document.getElementById('btnSendCoach').addEventListener('click', function() { sendChat(); });
                document.getElementById('coachInp').addEventListener('keydown', function(e) { if (e.key === 'Enter') sendChat(); });
            });

            if ('serviceWorker' in navigator && !window.PSH_API_BASE) navigator.serviceWorker.register('/sw.js');
            if (!profile || !profile.name) openSetup(profile);
            else {
                renderWeekBar();
                renderDashboard();
            }
            pullDeviceSyncOnBoot();
            refreshAiQuota();
            ['navDiary', 'navProgress'].forEach(function(navId) {
                var navEl = document.getElementById(navId);
                if (!navEl) return;
                navEl.addEventListener('click', function() {
                    ['viewDiary', 'viewProgress'].forEach(function(vid) {
                        var v = document.getElementById(vid);
                        if (v && v.style.display !== 'none') {
                            v.classList.remove('psh-view-enter');
                            void v.offsetWidth;
                            v.classList.add('psh-view-enter');
                        }
                    });
                });
            });
            var fabOpen = document.getElementById('fabAdd');
            if (fabOpen) fabOpen.addEventListener('click', function() { refreshAiQuota(); });
        })();
    </script>
    <div style="max-width:520px;margin:1.5rem auto;padding:0 1rem 1rem;text-align:center;font-size:.78rem;color:#a1a1aa;"><a href="https://psh-diet.onrender.com/privacy" style="color:#fca5a5;text-decoration:underline;">Privacy & Data Information</a></div>
    <script>
        (function() {
            var STORAGE_KEY = 'pshdiet_welcome_completed';
            var overlay = document.getElementById('pshWelcomeOverlay');
            if (!overlay) return;
            var startBtn = document.getElementById('pshWelcomeStartBtn');
            var skipBtn = document.getElementById('pshWelcomeSkipBtn');
            var closing = false;

            function markCompleted() {
                try { window.localStorage.setItem(STORAGE_KEY, 'true'); } catch (e) {}
            }

            function finishClose() {
                overlay.classList.add('psh-welcome-hidden');
                overlay.setAttribute('aria-hidden', 'true');
                document.body.classList.remove('psh-welcome-open');
            }

            function dismissWelcome() {
                if (closing) return;
                closing = true;
                markCompleted();
                overlay.classList.add('psh-welcome-leaving');
                var done = false;
                var onEnd = function(ev) {
                    if (done) return;
                    if (ev && ev.target !== overlay) return;
                    done = true;
                    overlay.removeEventListener('transitionend', onEnd);
                    finishClose();
                };
                overlay.addEventListener('transitionend', onEnd);
                window.setTimeout(onEnd, 420);
            }

            if (startBtn) startBtn.addEventListener('click', dismissWelcome);
            if (skipBtn) skipBtn.addEventListener('click', dismissWelcome);
        })();
    </script>
    <script>
        (function() {
            var PSH_APK_URL = 'https://github.com/parkash70841-hue/Diet-counter/releases/latest/download/PSH-Diet.apk';
            var btn = document.getElementById('btnInstallApk');
            if (!btn) return;

            var isStandalone = (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches) || window.navigator.standalone === true;
            var isAndroidWebView = /;\s*wv\)/i.test(navigator.userAgent || '');
            if (isStandalone || isAndroidWebView || window.PSH_API_BASE) {
                btn.classList.add('psh-install-hidden');
                return;
            }

            btn.addEventListener('click', function() {
                window.open(PSH_APK_URL, '_blank', 'noopener');
            });
        })();
    </script>
    <script>
        (function() {
            var overlay = document.getElementById('pshFeedbackOverlay');
            if (!overlay) return;
            var starsRow = document.getElementById('pshStarsRow');
            var ratingLabel = document.getElementById('pshRatingLabel');
            var tagsWrap = document.getElementById('pshFbTags');
            var commentEl = document.getElementById('pshFbComment');
            var submitBtn = document.getElementById('btnSubmitFeedback');
            var statusEl = document.getElementById('pshFbStatus');
            var closeBtn = document.getElementById('btnCloseFeedback');
            var selectedStar = 0;
            var selectedTags = [];
            var LABELS = ['', 'Needs work', 'Fair', 'Good', 'Great!', 'Love it!'];

            function showFeedbackToast(msg) {
                var t = document.getElementById('toast');
                if (!t) return;
                t.innerText = msg;
                t.classList.add('visible');
                window.setTimeout(function() { t.classList.remove('visible'); }, 2500);
            }

            function renderStars() {
                starsRow.querySelectorAll('.psh-star-btn').forEach(function(b) {
                    b.classList.toggle('active', Number(b.dataset.star) <= selectedStar);
                });
                ratingLabel.innerText = selectedStar ? (selectedStar + ' / 5 — ' + LABELS[selectedStar]) : 'Tap a star to rate';
            }

            function openFeedback() {
                statusEl.innerText = '';
                submitBtn.disabled = false;
                submitBtn.innerText = 'Submit Feedback';
                overlay.classList.add('psh-fb-open');
                renderStars();
            }

            function closeFeedback() {
                overlay.classList.remove('psh-fb-open');
            }

            var btnFooter = document.getElementById('btnFooterRate');
            var btnHistory = document.getElementById('btnHistoryRate');
            if (btnFooter) btnFooter.addEventListener('click', openFeedback);
            if (btnHistory) btnHistory.addEventListener('click', openFeedback);
            if (closeBtn) closeBtn.addEventListener('click', closeFeedback);
            overlay.addEventListener('click', function(e) {
                if (e.target === overlay) closeFeedback();
            });

            starsRow.addEventListener('click', function(e) {
                var b = e.target.closest('.psh-star-btn');
                if (!b) return;
                selectedStar = Number(b.dataset.star);
                statusEl.innerText = '';
                renderStars();
            });

            tagsWrap.addEventListener('click', function(e) {
                var t = e.target.closest('.psh-fb-tag');
                if (!t) return;
                var val = t.dataset.tag;
                var idx = selectedTags.indexOf(val);
                if (idx >= 0) {
                    selectedTags.splice(idx, 1);
                    t.classList.remove('selected');
                } else {
                    selectedTags.push(val);
                    t.classList.add('selected');
                }
            });

            submitBtn.addEventListener('click', async function() {
                if (!selectedStar) {
                    statusEl.innerText = 'Please tap a star rating first.';
                    return;
                }
                submitBtn.disabled = true;
                submitBtn.innerText = 'Sending...';
                statusEl.innerText = '';
                var prof = null;
                try { prof = JSON.parse(localStorage.getItem('pshdiet_profile') || 'null'); } catch (e) {}
                var isApk = /;\s*wv\)/i.test(navigator.userAgent || '');
                var isPwa = (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches) || window.navigator.standalone === true;
                var platform = isApk ? 'Android APK' : (isPwa ? 'Installed PWA' : 'Web Browser');
                try {
                    var res = await fetch((window.PSH_API_BASE || '') + '/api/feedback', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            rating: selectedStar,
                            tags: selectedTags,
                            comment: (commentEl.value || '').trim(),
                            userName: (prof && prof.name) ? String(prof.name) : 'Guest',
                            goalMode: (prof && prof.goalMode) ? String(prof.goalMode).toUpperCase() : '',
                            platform: platform
                        })
                    });
                    var data = await res.json();
                    if (!res.ok || data.error) {
                        statusEl.innerText = data.error || 'Could not send feedback. Please try again.';
                        submitBtn.disabled = false;
                        submitBtn.innerText = 'Submit Feedback';
                        return;
                    }
                    try {
                        localStorage.setItem('pshdiet_feedback_submitted', 'true');
                        localStorage.setItem('pshdiet_feedback_prompted', 'true');
                    } catch (e) {}
                    selectedStar = 0;
                    selectedTags = [];
                    commentEl.value = '';
                    tagsWrap.querySelectorAll('.psh-fb-tag').forEach(function(b) { b.classList.remove('selected'); });
                    closeFeedback();
                    showFeedbackToast('Thank you for your feedback!');
                } catch (err) {
                    statusEl.innerText = 'Network error. Please check your connection and try again.';
                    submitBtn.disabled = false;
                    submitBtn.innerText = 'Submit Feedback';
                }
            });

            // Non-intrusive one-time prompt after user has logged 3+ total meals
            window.setTimeout(function() {
                try {
                    if (localStorage.getItem('pshdiet_feedback_submitted') === 'true') return;
                    if (localStorage.getItem('pshdiet_feedback_prompted') === 'true') return;
                    var w = document.getElementById('pshWelcomeOverlay');
                    var s = document.getElementById('setupScreen');
                    if (w && !w.classList.contains('psh-welcome-hidden')) return;
                    if (s && s.style.display === 'block') return;
                    var hist = JSON.parse(localStorage.getItem('pshdiet_history') || '{}');
                    var totalMeals = 0;
                    Object.keys(hist).forEach(function(k) {
                        if (hist[k] && Array.isArray(hist[k].meals)) totalMeals += hist[k].meals.length;
                    });
                    if (totalMeals >= 3) {
                        localStorage.setItem('pshdiet_feedback_prompted', 'true');
                        openFeedback();
                    }
                } catch (e) {}
            }, 3500);
        })();
    </script>

    <!-- COMPULSORY EMAIL OTP LOGIN GATE (v1 LIVE) -->
    <style>
        @keyframes pshSpin { to { transform: rotate(360deg); } }
        @keyframes pshSlideInRight {
            from { opacity: 0; transform: translate3d(24px, 0, 0) scale(0.985); }
            to { opacity: 1; transform: translate3d(0, 0, 0) scale(1); }
        }
        @keyframes pshSlideInLeft {
            from { opacity: 0; transform: translate3d(-24px, 0, 0) scale(0.985); }
            to { opacity: 1; transform: translate3d(0, 0, 0) scale(1); }
        }
        #pshLiveOtpGate, #pshLiveBanGate {
            position: fixed; inset: 0; z-index: 99999; display: flex;
            align-items: center; justify-content: center; padding: 1.1rem;
            background: radial-gradient(circle at 50% -10%, rgba(239,68,68,0.18), transparent 48%), #070709;
            backdrop-filter: blur(12px); -webkit-backdrop-filter: blur(12px);
            opacity: 0; visibility: hidden; pointer-events: none;
            transition: opacity 0.32s cubic-bezier(0.22, 1, 0.36, 1), visibility 0.32s ease;
        }
        #pshLiveOtpGate.open, #pshLiveBanGate.open {
            opacity: 1; visibility: visible; pointer-events: auto;
        }
        .psh-otp-card {
            width: 100%; max-width: 400px; background: #111115;
            border: 1px solid rgba(255,255,255,0.1); border-radius: 22px;
            padding: 1.35rem 1.2rem; box-shadow: 0 26px 70px rgba(0,0,0,0.8);
            transform: translate3d(0, 16px, 0) scale(0.97); opacity: 0;
            transition: transform 0.38s cubic-bezier(0.22, 1, 0.36, 1), opacity 0.32s ease;
            overflow: hidden;
        }
        #pshLiveOtpGate.open .psh-otp-card, #pshLiveBanGate.open .psh-otp-card {
            transform: translate3d(0, 0, 0) scale(1); opacity: 1;
        }
        .psh-otp-pill {
            display: inline-block; font-size: 0.65rem; font-weight: 800; letter-spacing: 0.08em;
            text-transform: uppercase; color: #fca5a5; background: rgba(239,68,68,0.14);
            border: 1px solid rgba(239,68,68,0.34); padding: 0.24rem 0.62rem; border-radius: 999px;
            margin-bottom: 0.65rem;
        }
        .psh-step-bars {
            display: flex; gap: 6px; margin: 0.15rem 0 0.9rem;
        }
        .psh-step-bar {
            flex: 1; height: 4px; border-radius: 999px; background: rgba(255,255,255,0.1);
            overflow: hidden; position: relative;
        }
        .psh-step-bar > i {
            display: block; height: 100%; width: 0%; border-radius: 999px;
            background: linear-gradient(90deg, #ef4444, #f87171);
            box-shadow: 0 0 10px rgba(239,68,68,0.55);
            transition: width 0.42s cubic-bezier(0.22, 1, 0.36, 1);
        }
        .psh-step-bar.active > i { width: 100%; }
        .psh-step-pane { display: none; will-change: transform, opacity; }
        .psh-step-pane.active { display: block; }
        .psh-step-pane.anim-fwd { animation: pshSlideInRight 0.36s cubic-bezier(0.22, 1, 0.36, 1) both; }
        .psh-step-pane.anim-back { animation: pshSlideInLeft 0.36s cubic-bezier(0.22, 1, 0.36, 1) both; }
        .psh-age-row { display: flex; flex-direction: column; gap: 0.45rem; margin: 0.7rem 0 0.85rem; }
        .psh-age-opt {
            display: flex; align-items: flex-start; gap: 0.55rem; padding: 0.62rem 0.72rem;
            border-radius: 12px; border: 1px solid rgba(255,255,255,0.1); background: #0a0a0d;
            font-size: 0.75rem; color: #d4d4d8; cursor: pointer; line-height: 1.35;
            transition: border-color 0.2s ease, background 0.2s ease;
        }
        .psh-age-opt:has(input:checked) { border-color: rgba(239,68,68,0.45); background: rgba(239,68,68,0.06); }
        .psh-age-opt input { margin-top: 2px; accent-color: #ef4444; }
        .psh-otp-err {
            font-size: 0.74rem; color: #fca5a5; margin-top: 0.6rem; display: none; line-height: 1.4;
            padding: 0.5rem 0.68rem; border-radius: 10px;
            background: rgba(239,68,68,0.1); border: 1px solid rgba(239,68,68,0.28);
            animation: pshSlideInRight 0.25s ease both;
        }
        .psh-btn-spin {
            display: inline-block; width: 14px; height: 14px; border: 2px solid rgba(255,255,255,0.32);
            border-top-color: #ffffff; border-radius: 50%; animation: pshSpin 0.68s linear infinite;
            vertical-align: -2px; margin-right: 7px;
        }
        .psh-otp-btn-ok {
            background: linear-gradient(135deg, #22c55e, #16a34a) !important;
            transition: background 0.25s ease, transform 0.2s ease;
        }
        .psh-otp-subrow {
            display: flex; gap: 0.5rem; margin-top: 0.55rem;
        }
        .psh-otp-btn-sec {
            flex: 1; padding: 0.56rem; border-radius: 10px; border: 1px solid rgba(255,255,255,0.11);
            background: rgba(255,255,255,0.02); color: #a1a1aa; font-size: 0.74rem; font-weight: 700;
            cursor: pointer; transition: border-color 0.2s ease, color 0.2s ease, opacity 0.2s ease;
        }
        .psh-otp-btn-sec:hover:not(:disabled) { border-color: rgba(255,255,255,0.24); color: #fafafa; }
        .psh-otp-btn-sec:disabled { opacity: 0.5; cursor: not-allowed; }
    </style>

    <div id="pshLiveOtpGate" role="dialog" aria-modal="true" aria-labelledby="pshOtpHeading">
        <div class="psh-otp-card">
            <div class="psh-otp-pill">PSH Diet • Account Verification</div>
            <h2 id="pshOtpHeading" style="font-size:1.18rem; font-weight:800; margin-bottom:0.25rem; color:#fafafa;">Sign in with Email OTP</h2>
            <p id="pshOtpSub" style="font-size:0.76rem; color:#a1a1aa; line-height:1.45; margin-bottom:0.7rem;">Verify your email once to continue. Your session stays signed in on this device.</p>

            <div class="psh-step-bars" aria-hidden="true">
                <div class="psh-step-bar active" id="pshBar1"><i></i></div>
                <div class="psh-step-bar" id="pshBar2"><i></i></div>
            </div>

            <div id="pshOtpStep1" class="psh-step-pane active">
                <label class="field-lbl" for="pshOtpName">Your Name</label>
                <input type="text" id="pshOtpName" class="field-inp" placeholder="e.g. Alex Sharma" autocomplete="name" style="margin-bottom:0.65rem;">
                <label class="field-lbl" for="pshOtpEmail">Email Address</label>
                <input type="email" id="pshOtpEmail" class="field-inp" placeholder="you@example.com" autocomplete="email">

                <div class="psh-age-row">
                    <label class="psh-age-opt">
                        <input type="radio" name="pshAgeGate" value="18+" checked>
                        <span><strong>I am 18 or older</strong> and agree to use PSH Diet responsibly.</span>
                    </label>
                    <label class="psh-age-opt">
                        <input type="radio" name="pshAgeGate" value="under18_parent">
                        <span><strong>I am under 18</strong> and using PSH Diet under parent or guardian guidance.</span>
                    </label>
                </div>

                <button type="button" id="pshOtpSendBtn" class="btn-primary">Send 6-Digit OTP</button>
            </div>

            <div id="pshOtpStep2" class="psh-step-pane">
                <div id="pshOtpSentNote" style="background:rgba(34,197,94,0.12); border:1px solid rgba(34,197,94,0.34); color:#86efac; border-radius:11px; padding:0.65rem 0.75rem; font-size:0.75rem; margin-bottom:0.75rem; line-height:1.4;"></div>
                <label class="field-lbl" for="pshOtpCode">Enter 6-Digit Code</label>
                <input type="text" id="pshOtpCode" class="field-inp" maxlength="6" inputmode="numeric" autocomplete="one-time-code" placeholder="••••••" style="letter-spacing:0.28em; font-weight:800; font-size:1.05rem; text-align:center;">
                <button type="button" id="pshOtpVerifyBtn" class="btn-primary" style="margin-top:0.75rem;">Verify &amp; Continue</button>
                <div class="psh-otp-subrow">
                    <button type="button" id="pshOtpBackBtn" class="psh-otp-btn-sec">&larr; Change Email</button>
                    <button type="button" id="pshOtpResendBtn" class="psh-otp-btn-sec" disabled>Resend (25s)</button>
                </div>
            </div>
            <div id="pshOtpErr" class="psh-otp-err"></div>
        </div>
    </div>

    <div id="pshLiveBanGate" role="alertdialog" aria-modal="true">
        <div class="psh-otp-card" style="border-color:rgba(239,68,68,0.45); text-align:center;">
            <div class="psh-otp-pill" id="pshBanBadge">Account Restricted</div>
            <h2 id="pshBanTitle" style="font-size:1.15rem; font-weight:800; color:#fafafa; margin-bottom:0.45rem;">Access Temporarily Unavailable</h2>
            <p id="pshBanMsg" style="font-size:0.78rem; color:#d4d4d8; line-height:1.5;">Your account has been restricted by the administrator.</p>
            <button type="button" id="btnBanLogout" class="psh-otp-btn-sec" style="width:100%; margin-top:0.9rem;">Log Out / Switch Account</button>
        </div>
    </div>

    <script>
    (function() {
        var gate = document.getElementById('pshLiveOtpGate');
        var banGate = document.getElementById('pshLiveBanGate');
        var errBox = document.getElementById('pshOtpErr');
        var step1 = document.getElementById('pshOtpStep1');
        var step2 = document.getElementById('pshOtpStep2');
        var bar2 = document.getElementById('pshBar2');
        var headingEl = document.getElementById('pshOtpHeading');
        var subEl = document.getElementById('pshOtpSub');
        var apiBase = (window.PSH_API_BASE || '');
        var pingTimer = null;
        var resendTimer = null;
        var currentUser = null;

        function setBtnLoading(btn, loading, label) {
            if (!btn) return;
            btn.disabled = !!loading;
            btn.classList.remove('psh-otp-btn-ok');
            if (loading) {
                btn.innerHTML = '<span class="psh-btn-spin"></span>' + label;
            } else {
                btn.textContent = label;
            }
        }
        function setBtnSuccess(btn, label) {
            if (!btn) return;
            btn.disabled = true;
            btn.classList.add('psh-otp-btn-ok');
            btn.textContent = '✓ ' + label;
        }
        function goUserStep(n, dir) {
            showErr('');
            var showEl = (n === 2) ? step2 : step1;
            var hideEl = (n === 2) ? step1 : step2;
            if (hideEl) hideEl.classList.remove('active', 'anim-fwd', 'anim-back');
            if (showEl) {
                showEl.classList.remove('anim-fwd', 'anim-back');
                void showEl.offsetWidth;
                showEl.classList.add('active', dir === 'back' ? 'anim-back' : 'anim-fwd');
            }
            if (bar2) bar2.classList.toggle('active', n === 2);
            if (headingEl) headingEl.textContent = (n === 2) ? 'Enter Verification Code' : 'Sign in with Email OTP';
            if (subEl) subEl.textContent = (n === 2)
                ? 'Type the 6-digit code sent to your inbox.'
                : 'Verify your email once to continue. Your session stays signed in on this device.';
            if (n === 2) {
                setTimeout(function() {
                    var c = document.getElementById('pshOtpCode');
                    if (c) c.focus();
                }, 220);
            }
        }
        function startResendCooldown(sec) {
            var rBtn = document.getElementById('pshOtpResendBtn');
            if (!rBtn) return;
            if (resendTimer) clearInterval(resendTimer);
            var left = sec || 25;
            rBtn.disabled = true;
            rBtn.textContent = 'Resend (' + left + 's)';
            resendTimer = setInterval(function() {
                left -= 1;
                if (left <= 0) {
                    clearInterval(resendTimer);
                    resendTimer = null;
                    rBtn.disabled = false;
                    rBtn.textContent = 'Resend OTP';
                } else {
                    rBtn.textContent = 'Resend (' + left + 's)';
                }
            }, 1000);
        }
        function setBootLocked(locked) {
            var st = document.getElementById('pshAuthBootLock');
            if (locked) {
                if (!st) {
                    st = document.createElement('style');
                    st.id = 'pshAuthBootLock';
                    st.textContent = 'header.app-header,main.page,section.page,nav.bottom-bar,#welcomeOverlay,#setupOverlay{visibility:hidden!important;opacity:0!important;pointer-events:none!important;}';
                    document.head.appendChild(st);
                }
            } else if (st) {
                st.remove();
            }
        }
        function syncAccountUi(u) {
            currentUser = u || null;
            var card = document.getElementById('pshAccountCard');
            var hBtn = document.getElementById('btnHeaderLogout');
            var nEl = document.getElementById('pshAccName');
            var eEl = document.getElementById('pshAccEmail');
            if (u && u.email) {
                if (nEl) nEl.textContent = u.name || 'Athlete';
                if (eEl) eEl.textContent = u.email;
                if (card) card.style.display = 'block';
                if (hBtn) hBtn.style.display = 'inline-flex';
            } else {
                if (card) card.style.display = 'none';
                if (hBtn) hBtn.style.display = 'none';
            }
        }
        function doUserLogout(skipConfirm) {
            if (!skipConfirm) {
                var label = (currentUser && currentUser.email) ? (' of ' + currentUser.email) : '';
                if (!window.confirm('Log out' + label + '?')) return;
            }
            if (pingTimer) { clearInterval(pingTimer); pingTimer = null; }
            if (resendTimer) { clearInterval(resendTimer); resendTimer = null; }
            fetch(apiBase + '/api/otp/logout', { method: 'POST', credentials: 'include' })
                .catch(function() {})
                .finally(function() {
                    syncAccountUi(null);
                    if (banGate) banGate.classList.remove('open');
                    var cIn = document.getElementById('pshOtpCode');
                    if (cIn) cIn.value = '';
                    setBtnLoading(document.getElementById('pshOtpSendBtn'), false, 'Send 6-Digit OTP');
                    setBtnLoading(document.getElementById('pshOtpVerifyBtn'), false, 'Verify & Continue');
                    setBootLocked(true);
                    goUserStep(1, 'back');
                    if (gate) gate.classList.add('open');
                });
        }
        window.pshAccountLogout = function() { doUserLogout(false); };

        function showErr(m) {
            if (!errBox) return;
            errBox.textContent = m || '';
            errBox.style.display = m ? 'block' : 'none';
        }
        function showBan(status, untilTs) {
            if (gate) gate.classList.remove('open');
            if (!banGate) return;
            var badge = document.getElementById('pshBanBadge');
            var ttl = document.getElementById('pshBanTitle');
            var msg = document.getElementById('pshBanMsg');
            if (status === 'banned') {
                if (badge) badge.textContent = 'Account Banned';
                if (ttl) ttl.textContent = 'This account is banned';
                if (msg) msg.textContent = 'Your access to PSH Diet has been permanently disabled by the administrator.';
            } else {
                var extra = untilTs ? (' until ' + new Date(untilTs * 1000).toLocaleString()) : '';
                if (badge) badge.textContent = 'Account Suspended';
                if (ttl) ttl.textContent = 'Account Temporarily Suspended';
                if (msg) msg.textContent = 'Your access is temporarily suspended' + extra + '. Please try again later.';
            }
            banGate.classList.add('open');
        }
        function detectPlatform() {
            var ua = navigator.userAgent || '';
            return (/PSH-Diet-APK|wv|Android.*Version\/[\d.]+/i.test(ua)) ? 'APK' : 'WEB';
        }
        function sendPing() {
            fetch(apiBase + '/api/presence/ping', {
                method: 'POST',
                credentials: 'include',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ platform: detectPlatform() })
            }).then(function(r) { return r.json(); }).then(function(d) {
                if (d && (d.status === 'banned' || d.status === 'suspended')) {
                    showBan(d.status, d.suspended_until);
                }
            }).catch(function() {});
        }
        function startPresence() {
            sendPing();
            if (pingTimer) clearInterval(pingTimer);
            pingTimer = setInterval(sendPing, 45000);
        }
        function checkSession() {
            fetch(apiBase + '/api/otp/me', { credentials: 'include' })
                .then(function(r) { return r.json(); })
                .then(function(d) {
                    if (d && (d.status === 'banned' || d.status === 'suspended')) {
                        showBan(d.status, d.suspended_until);
                        return;
                    }
                    if (d && d.authenticated) {
                        setBootLocked(false);
                        syncAccountUi({ name: d.name, email: d.email });
                        if (gate) gate.classList.remove('open');
                        startPresence();
                    } else {
                        setBootLocked(true);
                        syncAccountUi(null);
                        if (gate) gate.classList.add('open');
                    }
                })
                .catch(function() {
                    if (gate) gate.classList.add('open');
                });
        }

        var btnSend = document.getElementById('pshOtpSendBtn');
        var btnVerify = document.getElementById('pshOtpVerifyBtn');
        var btnBack = document.getElementById('pshOtpBackBtn');
        var btnResend = document.getElementById('pshOtpResendBtn');
        var emailInp = document.getElementById('pshOtpEmail');
        var codeInp = document.getElementById('pshOtpCode');

        function requestUserOtp(isResend) {
            showErr('');
            var email = (emailInp ? emailInp.value : '').trim().toLowerCase();
            var name = (document.getElementById('pshOtpName').value || '').trim();
            var ageEl = document.querySelector('input[name="pshAgeGate"]:checked');
            var ageConsent = ageEl ? ageEl.value : '18+';
            if (!email || email.indexOf('@') === -1) { showErr('Please enter a valid email address.'); return; }
            if (isResend) {
                if (btnResend) { btnResend.disabled = true; btnResend.textContent = 'Sending...'; }
            } else {
                setBtnLoading(btnSend, true, 'Sending code...');
            }
            fetch(apiBase + '/api/otp/send', {
                method: 'POST',
                credentials: 'include',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ email: email, name: name, age_consent: ageConsent, platform: detectPlatform() })
            }).then(function(r) { return r.json().then(function(j) { return { ok: r.ok, data: j }; }); })
              .then(function(res) {
                if (!isResend) setBtnLoading(btnSend, false, 'Send 6-Digit OTP');
                if (!res.ok) {
                    if (isResend && btnResend) { btnResend.disabled = false; btnResend.textContent = 'Resend OTP'; }
                    showErr((res.data && res.data.error) || 'Could not send OTP. Please try again.');
                    return;
                }
                document.getElementById('pshOtpSentNote').textContent = 'Code sent to ' + email + '. Check your inbox (or spam folder).';
                if (codeInp) codeInp.value = '';
                startResendCooldown(25);
                if (!isResend) goUserStep(2, 'fwd');
              })
              .catch(function() {
                if (isResend && btnResend) { btnResend.disabled = false; btnResend.textContent = 'Resend OTP'; }
                else setBtnLoading(btnSend, false, 'Send 6-Digit OTP');
                showErr('Network error while sending OTP.');
              });
        }

        function submitUserVerify() {
            showErr('');
            var email = (emailInp ? emailInp.value : '').trim().toLowerCase();
            var name = (document.getElementById('pshOtpName').value || '').trim();
            var code = (codeInp ? codeInp.value : '').replace(/\D/g, '').trim();
            var ageEl = document.querySelector('input[name="pshAgeGate"]:checked');
            var ageConsent = ageEl ? ageEl.value : '18+';
            if (code.length !== 6) { showErr('Please enter the 6-digit code.'); return; }
            setBtnLoading(btnVerify, true, 'Verifying...');
            fetch(apiBase + '/api/otp/verify', {
                method: 'POST',
                credentials: 'include',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ email: email, name: name, code: code, age_consent: ageConsent, platform: detectPlatform() })
            }).then(function(r) { return r.json().then(function(j) { return { ok: r.ok, data: j }; }); })
              .then(function(res) {
                if (!res.ok) {
                    setBtnLoading(btnVerify, false, 'Verify & Continue');
                    if (res.data && (res.data.status === 'banned' || res.data.status === 'suspended')) {
                        showBan(res.data.status, res.data.suspended_until);
                        return;
                    }
                    showErr((res.data && res.data.error) || 'Invalid or expired OTP.');
                    return;
                }
                setBtnSuccess(btnVerify, 'Verified');
                syncAccountUi({ name: (res.data && res.data.name) || name, email: (res.data && res.data.email) || email });
                setTimeout(function() {
                    setBootLocked(false);
                    if (gate) gate.classList.remove('open');
                    setBtnLoading(btnVerify, false, 'Verify & Continue');
                    startPresence();
                }, 360);
              })
              .catch(function() {
                setBtnLoading(btnVerify, false, 'Verify & Continue');
                showErr('Network error while verifying OTP.');
              });
        }

        if (btnSend) btnSend.addEventListener('click', function() { requestUserOtp(false); });
        if (btnResend) btnResend.addEventListener('click', function() { requestUserOtp(true); });
        if (btnBack) btnBack.addEventListener('click', function() { goUserStep(1, 'back'); });
        if (btnVerify) btnVerify.addEventListener('click', submitUserVerify);

        if (emailInp) emailInp.addEventListener('keydown', function(e) { if (e.key === 'Enter') { e.preventDefault(); requestUserOtp(false); } });
        if (codeInp) {
            codeInp.addEventListener('input', function() {
                this.value = this.value.replace(/\D/g, '').slice(0, 6);
            });
            codeInp.addEventListener('keydown', function(e) { if (e.key === 'Enter') { e.preventDefault(); submitUserVerify(); } });
        }

        var btnLogoutCard = document.getElementById('btnPshLogout');
        var btnLogoutHdr = document.getElementById('btnHeaderLogout');
        var btnLogoutBan = document.getElementById('btnBanLogout');
        if (btnLogoutCard) btnLogoutCard.addEventListener('click', function() { doUserLogout(false); });
        if (btnLogoutHdr) btnLogoutHdr.addEventListener('click', function() { doUserLogout(false); });
        if (btnLogoutBan) btnLogoutBan.addEventListener('click', function() { doUserLogout(true); });

        document.addEventListener('visibilitychange', function() {
            if (!document.hidden && gate && !gate.classList.contains('open')) sendPing();
        });
        checkSession();
    })();
    </script>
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

@app.route('/api/auth/logout', methods=['POST'])
def auth_logout():
    if not app.secret_key:
        return jsonify({'logged_out': True})
    session.clear()
    return jsonify({'logged_out': True})

@app.route('/')
def index():
    page_html = HTML_TEMPLATE
    auth_state = 'guest'
    try:
        _ensure_psh_auth_tables()
        conn = _psh_auth_db_connect()
        try:
            u = _psh_current_user(conn)
            if u:
                if u.get('status') in ('banned', 'suspended'):
                    auth_state = 'restricted'
                else:
                    auth_state = 'authed'
        finally:
            conn.close()
    except Exception:
        auth_state = 'guest'

    if auth_state != 'authed':
        boot_lock_css = (
            '<style id="pshAuthBootLock">'
            'header.app-header,main.page,section.page,nav.bottom-bar,#welcomeOverlay,#setupOverlay'
            '{visibility:hidden!important;opacity:0!important;pointer-events:none!important;}'
            '</style></head>'
        )
        page_html = page_html.replace('</head>', boot_lock_css, 1)
        if auth_state == 'restricted':
            page_html = page_html.replace('<div id="pshLiveBanGate" ', '<div id="pshLiveBanGate" class="open" ', 1)
        else:
            page_html = page_html.replace('<div id="pshLiveOtpGate" ', '<div id="pshLiveOtpGate" class="open" ', 1)

    resp = make_response(page_html, 200)
    resp.headers['Content-Type'] = 'text/html; charset=utf-8'
    resp.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    resp.headers['Pragma'] = 'no-cache'
    return resp

_PSH_ICON_192_B64 = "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"
_PSH_ICON_512_B64 = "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"
_PSH_ICON_192_BYTES = base64.b64decode(_PSH_ICON_192_B64)
_PSH_ICON_512_BYTES = base64.b64decode(_PSH_ICON_512_B64)

@app.route('/icon-192.png')
def psh_icon_192():
    resp = make_response(_PSH_ICON_192_BYTES)
    resp.headers['Content-Type'] = 'image/png'
    resp.headers['Cache-Control'] = 'public, max-age=604800'
    return resp

@app.route('/icon-512.png')
def psh_icon_512():
    resp = make_response(_PSH_ICON_512_BYTES)
    resp.headers['Content-Type'] = 'image/png'
    resp.headers['Cache-Control'] = 'public, max-age=604800'
    return resp

@app.route('/favicon.ico')
def psh_favicon():
    resp = make_response(_PSH_ICON_192_BYTES)
    resp.headers['Content-Type'] = 'image/png'
    resp.headers['Cache-Control'] = 'public, max-age=604800'
    return resp

@app.route('/manifest.json')
def manifest():
    return jsonify({
        "name": "PSH Diet - Smart Nutrition & Macro Tracker",
        "short_name": "PSH Diet",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#09090b",
        "theme_color": "#09090b",
        "icons": [
            {
                "src": "/icon-192.png",
                "sizes": "192x192",
                "type": "image/png",
                "purpose": "any maskable"
            },
            {
                "src": "/icon-512.png",
                "sizes": "512x512",
                "type": "image/png",
                "purpose": "any maskable"
            }
        ]
    })

@app.route('/sw.js')
def service_worker():
    js = "self.addEventListener('install',()=>self.skipWaiting());self.addEventListener('activate',e=>e.waitUntil(clients.claim()));self.addEventListener('fetch',e=>{});"
    return js, 200, {'Content-Type': 'application/javascript'}

@app.route('/privacy')
def privacy_policy():
    html = """<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><meta name='theme-color' content='#09090b'><title>PSH Diet Privacy</title><style>body{margin:0;background:#09090b;color:#fafafa;font:16px/1.6 system-ui,sans-serif}main{max-width:760px;margin:36px auto;padding:24px}h1,h2{line-height:1.2}h2{margin-top:28px;color:#fca5a5}a{color:#fca5a5}p,li{color:#d4d4d8}</style></head><body><main><h1>PSH Diet — Privacy & Data Information</h1><p><strong>Last updated: 10 December 2026</strong></p><p>PSH Diet is a nutrition tracking web app. This page explains what information the app handles and where it is stored.</p><h2>Information stored on your device</h2><p>Your profile, food log, custom foods and history are stored in your browser's local storage on the device you use. They are not automatically synced to a PSH Diet account or across devices. Anyone with access to your unlocked device or browser profile may be able to view this information.</p><h2>Information sent for AI features</h2><p>When you use AI food text analysis, AI Coach or food-photo analysis, the relevant text, profile/meal context, or selected food image is sent to the PSH Diet server. The server sends the required prompt or image to the Google Gemini API to generate a response. Do not submit information you do not want processed by these services. The Gemini API provider's terms and privacy documentation also apply to that processing.</p><h2>Photos</h2><p>Food photos submitted for analysis are processed in memory by the server and are not intentionally saved as user photo files by PSH Diet. Avoid including faces, addresses, documents or other unrelated personal information in food photos.</p><h2>Service and security data</h2><p>The hosting provider may process technical information such as IP address, request time and error logs to operate and protect the service. Personal tracking remains available in guest mode. Optional username/password accounts are intended for community publishing and require server-side database configuration. Use a unique password and do not reuse passwords from other services.</p><h2>Your choices and deletion</h2><ul><li>You can clear PSH Diet's locally stored information by clearing this site's data/storage in your browser settings.</li><li>Clearing browser data may permanently erase your locally stored food history and profile. Export or otherwise save anything you need first, if an export feature is available.</li><li>You can avoid sending information to AI services by not using the AI features.</li></ul><h2>Children and sensitive information</h2><p>Do not use PSH Diet to submit highly sensitive personal information. If you are under the age required by the applicable service terms, use the service only with the permission and involvement of a parent or guardian where required.</p><h2>Changes and contact</h2><p>This notice may be updated as the app changes. For questions about this app, contact the developer through <a href='https://www.instagram.com/prksh.fitness/'>@prksh.fitness</a>.</p><p><a href='/'>Return to PSH Diet</a></p></main></body></html>"""
    return make_response(html, 200, {'Content-Type': 'text/html; charset=utf-8'})


_psh_quota_lock = threading.Lock()
_psh_quota_db_ready = False

def _psh_client_ip():
    fwd = (request.headers.get('X-Forwarded-For') or '').split(',')[0].strip()
    return fwd or (request.remote_addr or 'unknown')

def _psh_ip_hash():
    import hashlib
    return hashlib.sha256(_psh_client_ip().encode('utf-8')).hexdigest()[:20]

def _psh_device_id():
    raw = (request.headers.get('X-PSH-Device-Id') or '').strip()
    clean = re.sub(r'[^a-zA-Z0-9_-]', '', raw)[:48]
    return clean or ('ip_' + _psh_ip_hash())

def _ensure_psh_quota_tables():
    global _psh_quota_db_ready
    if _psh_quota_db_ready:
        return
    with _psh_quota_lock:
        if _psh_quota_db_ready:
            return
        conn = _feedback_db_connect()
        try:
            db_execute(conn, '''CREATE TABLE IF NOT EXISTS ai_daily_usage (
                day_key VARCHAR(16) NOT NULL,
                bucket_key VARCHAR(80) NOT NULL,
                scan_count INTEGER NOT NULL DEFAULT 0,
                search_count INTEGER NOT NULL DEFAULT 0,
                coach_count INTEGER NOT NULL DEFAULT 0,
                total_count INTEGER NOT NULL DEFAULT 0,
                last_ts REAL NOT NULL DEFAULT 0,
                PRIMARY KEY (day_key, bucket_key)
            )''')
            db_execute(conn, '''CREATE TABLE IF NOT EXISTS device_sync_state (
                sync_key VARCHAR(80) PRIMARY KEY,
                ip_hash VARCHAR(32) NOT NULL,
                active_session_id VARCHAR(64) NOT NULL DEFAULT '',
                payload_json TEXT NOT NULL DEFAULT '{}',
                updated_at REAL NOT NULL DEFAULT 0
            )''')
            conn.commit()
            _psh_quota_db_ready = True
        finally:
            conn.close()

def _psh_quota_limits():
    return {
        'total': max(5, int(os.environ.get('DAILY_AI_LIMIT', '60'))),
        'scan': max(2, int(os.environ.get('DAILY_SCAN_LIMIT', '30'))),
        'search': max(3, int(os.environ.get('DAILY_SEARCH_LIMIT', '25'))),
        'coach': max(5, int(os.environ.get('DAILY_COACH_LIMIT', '30'))),
        'cooldown': max(0, float(os.environ.get('AI_COOLDOWN_SECONDS', '2'))),
    }

def _psh_get_quota_snapshot():
    _ensure_psh_quota_tables()
    day_key = time.strftime('%Y-%m-%d', time.gmtime())
    buckets = ['ip:' + _psh_ip_hash(), 'dev:' + _psh_device_id()]
    limits = _psh_quota_limits()
    used_total = used_scan = used_search = used_coach = 0
    last_ts = 0.0
    conn = _feedback_db_connect()
    try:
        for b in buckets:
            cur = db_execute(conn, 'SELECT scan_count, search_count, coach_count, total_count, last_ts FROM ai_daily_usage WHERE day_key = %s AND bucket_key = %s', (day_key, b))
            row = cur.fetchone()
            if row:
                used_scan = max(used_scan, int(row[0] or 0))
                used_search = max(used_search, int(row[1] or 0))
                used_coach = max(used_coach, int(row[2] or 0))
                used_total = max(used_total, int(row[3] or 0))
                last_ts = max(last_ts, float(row[4] or 0.0))
    finally:
        conn.close()
    return {
        'used': used_total,
        'limit': limits['total'],
        'remaining': max(0, limits['total'] - used_total),
        'scanRemaining': max(0, limits['scan'] - used_scan),
        'searchRemaining': max(0, limits['search'] - used_search),
        'coachRemaining': max(0, limits['coach'] - used_coach),
        'lastTs': last_ts,
        'limits': limits,
        'usedByKind': {'scan': used_scan, 'search': used_search, 'coach': used_coach},
    }

def _psh_consume_ai_quota(kind):
    _ensure_psh_quota_tables()
    with _psh_quota_lock:
        snap = _psh_get_quota_snapshot()
        now = time.time()
        limits = snap['limits']
        if snap['lastTs'] and (now - snap['lastTs']) < limits['cooldown']:
            return False, 'Please wait a moment before sending another AI request.', snap
        if snap['used'] >= limits['total']:
            return False, f"Daily AI limit reached ({limits['total']}/{limits['total']}). Resets at midnight UTC — manual food logging remains unlimited!", snap
        if snap['usedByKind'].get(kind, 0) >= limits[kind]:
            label = {'scan': 'photo scan', 'search': 'AI food search', 'coach': 'AI Coach'}.get(kind, 'AI')
            return False, f"Daily {label} limit reached ({limits[kind]}/{limits[kind]}). Resets at midnight UTC.", snap
        day_key = time.strftime('%Y-%m-%d', time.gmtime())
        buckets = list({'ip:' + _psh_ip_hash(), 'dev:' + _psh_device_id()})
        col = {'scan': 'scan_count', 'search': 'search_count', 'coach': 'coach_count'}[kind]
        conn = _feedback_db_connect()
        try:
            for b in buckets:
                cur = db_execute(conn, 'SELECT total_count FROM ai_daily_usage WHERE day_key = %s AND bucket_key = %s', (day_key, b))
                if cur.fetchone():
                    db_execute(conn, f'UPDATE ai_daily_usage SET {col} = {col} + 1, total_count = total_count + 1, last_ts = %s WHERE day_key = %s AND bucket_key = %s', (now, day_key, b))
                else:
                    sc = 1 if kind == 'scan' else 0
                    se = 1 if kind == 'search' else 0
                    co = 1 if kind == 'coach' else 0
                    db_execute(conn, 'INSERT INTO ai_daily_usage (day_key, bucket_key, scan_count, search_count, coach_count, total_count, last_ts) VALUES (%s, %s, %s, %s, %s, 1, %s)', (day_key, b, sc, se, co, now))
            conn.commit()
        finally:
            conn.close()
        updated = _psh_get_quota_snapshot()
        return True, '', {
            'used': updated['used'],
            'limit': updated['limit'],
            'remaining': updated['remaining'],
            'scanRemaining': updated['scanRemaining'],
            'searchRemaining': updated['searchRemaining'],
            'coachRemaining': updated['coachRemaining'],
        }

@app.route('/api/ai_quota', methods=['GET'])
def api_ai_quota():
    try:
        snap = _psh_get_quota_snapshot()
        return jsonify({
            'quota': {
                'used': snap['used'],
                'limit': snap['limit'],
                'remaining': snap['remaining'],
                'scanRemaining': snap['scanRemaining'],
                'searchRemaining': snap['searchRemaining'],
                'coachRemaining': snap['coachRemaining'],
            },
            'providers': {
                'gemini': bool((os.environ.get('GEMINI_API_KEY') or '').strip()),
                'grok': bool((os.environ.get('GROK_API_KEY') or os.environ.get('GROQ_API_KEY') or '').strip()),
            }
        })
    except Exception:
        return jsonify({'quota': {'used': 0, 'limit': 60, 'remaining': 60}})

@app.route('/api/device_sync', methods=['GET', 'POST'])
@rate_limit(40)
def api_device_sync():
    try:
        _ensure_psh_quota_tables()
        ip_h = _psh_ip_hash()
        dev_id = _psh_device_id()
        ses_id = (request.headers.get('X-PSH-Session-Id') or '')[:64]
        conn = _feedback_db_connect()
        try:
            if request.method == 'GET':
                cur = db_execute(conn, 'SELECT payload_json, updated_at, active_session_id FROM device_sync_state WHERE sync_key = %s', (dev_id,))
                row = cur.fetchone()
                if not row:
                    cur = db_execute(conn, 'SELECT payload_json, updated_at, active_session_id FROM device_sync_state WHERE ip_hash = %s ORDER BY updated_at DESC LIMIT 1', (ip_h,))
                    row = cur.fetchone()
                snap = _psh_get_quota_snapshot()
                q_out = {'used': snap['used'], 'limit': snap['limit'], 'remaining': snap['remaining']}
                if not row:
                    return jsonify({'synced': False, 'quota': q_out})
                return jsonify({'synced': True, 'payload': json.loads(row[0] or '{}'), 'updatedAt': row[1], 'activeSessionId': row[2], 'quota': q_out})
            data = request.get_json(silent=True)
            if not isinstance(data, dict):
                return jsonify({'error': 'Invalid sync payload'}), 400
            raw_json = json.dumps({
                'profile': data.get('profile'),
                'historyData': data.get('historyData'),
                'customFoods': data.get('customFoods'),
            }, ensure_ascii=False)
            if len(raw_json) > 150000:
                return jsonify({'error': 'Sync payload too large'}), 413
            now_ms = int(time.time() * 1000)
            cur = db_execute(conn, 'SELECT sync_key FROM device_sync_state WHERE sync_key = %s', (dev_id,))
            if cur.fetchone():
                db_execute(conn, 'UPDATE device_sync_state SET ip_hash = %s, active_session_id = %s, payload_json = %s, updated_at = %s WHERE sync_key = %s', (ip_h, ses_id, raw_json, now_ms, dev_id))
            else:
                db_execute(conn, 'INSERT INTO device_sync_state (sync_key, ip_hash, active_session_id, payload_json, updated_at) VALUES (%s, %s, %s, %s, %s)', (dev_id, ip_h, ses_id, raw_json, now_ms))
            conn.commit()
            return jsonify({'ok': True, 'updatedAt': now_ms})
        finally:
            conn.close()
    except Exception:
        app.logger.exception('Device sync failed')
        return jsonify({'ok': False}), 500

@app.route('/api/session_claim', methods=['POST'])
@rate_limit(30)
def api_session_claim():
    try:
        _ensure_psh_quota_tables()
        ip_h = _psh_ip_hash()
        dev_id = _psh_device_id()
        ses_id = (request.headers.get('X-PSH-Session-Id') or '')[:64]
        conn = _feedback_db_connect()
        try:
            db_execute(conn, 'UPDATE device_sync_state SET active_session_id = %s WHERE sync_key = %s OR ip_hash = %s', (ses_id, dev_id, ip_h))
            conn.commit()
        finally:
            conn.close()
        return jsonify({'ok': True, 'sessionId': ses_id})
    except Exception:
        return jsonify({'ok': False}), 500

@app.route('/scan_food', methods=['POST'])
@rate_limit(8)
def scan_food():
    try:
        allowed, limit_msg, quota_info = _psh_consume_ai_quota('scan')
        if not allowed:
            return jsonify({'error': limit_msg, 'quota': {'used': quota_info['used'], 'limit': quota_info['limit'], 'remaining': quota_info['remaining']}}), 429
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
        parsed = call_ai_json(prompt, img=img)
        if isinstance(parsed, dict) and 'items' in parsed:
            items = parsed['items']
        elif isinstance(parsed, list):
            items = parsed
        else:
            items = [parsed]

        if not isinstance(items, list):
            return jsonify({'error': 'The scanner could not interpret the food clearly. Please try another photo or enter it manually.'}), 502

        items = _normalize_ai_food_items(items)

        return jsonify({
            'items': items,
            'quota': quota_info,
            'notice': 'Nutrition values are estimates. Actual values vary with portion size, recipe and added oil or ghee.'
        })
    except Exception:
        app.logger.exception('AI food photo analysis failed')
        return jsonify({'error': 'Food photo analysis is temporarily unavailable. Please try again later.'}), 502

def _normalize_ai_food_items(raw_items):
    """Normalize per-unit macros & qty from AI food scan/text search so values are never double-multiplied."""
    normalized = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        item = dict(item)
        raw_name = str(item.get('name', 'Food')).strip() or 'Food'
        try:
            qty = float(item.get('qty', 1))
            qty = min(20, max(0.5, qty)) if qty > 0 else 1
        except (TypeError, ValueError):
            qty = 1
        # Strip redundant leading count from name when qty > 1 (e.g. "5 eggs" with qty=5 -> "Eggs")
        if qty > 1:
            qty_int = int(qty) if qty == int(qty) else None
            if qty_int is not None:
                m_lead = re.match(r'^' + str(qty_int) + r'\s*x?\s+(.+)$', raw_name, re.I)
                if m_lead:
                    raw_name = m_lead.group(1).strip()
        item['name'] = raw_name
        item['qty'] = int(qty) if qty == int(qty) else round(qty, 1)

        for k in ('calories', 'protein', 'carbs', 'fats'):
            try:
                val = float(item.get(k, 0))
                item[k] = max(0.0, round(val, 1))
            except (TypeError, ValueError):
                item[k] = 0.0

        name = raw_name.lower()
        plain_roti = re.search(r'\b(roti|chapati|chapatti|phulka)s?\b', name) and not re.search(r'\b(paratha|naan|kulcha|puri|fried|stuffed|ghee|butter)\b', name)
        egg_white = re.search(r'\begg\s*whites?\b', name) and not re.search(r'\b(omelette|omelet|bhurji|curry|roll|scramble)\b', name)
        plain_egg = (not egg_white) and re.search(r'\b(boiled eggs?|hard boiled eggs?|whole eggs?|eggs?)\b', name) and not re.search(r'\b(omelette|omelet|bhurji|curry|roll|fried rice|scramble|sandwich|puff|noodles)\b', name)
        plain_banana = re.search(r'\b(bananas?)\b', name) and not re.search(r'\b(shake|smoothie|chips|bread|cake|fried|milkshake)\b', name)

        if plain_roti:
            item.update({'calories': 104, 'protein': 3.5, 'carbs': 20, 'fats': 0.5})
        elif egg_white:
            item.update({'calories': 17, 'protein': 3.6, 'carbs': 0.2, 'fats': 0.1})
        elif plain_egg:
            item.update({'calories': 72, 'protein': 6.3, 'carbs': 0.4, 'fats': 5.0})
        elif plain_banana:
            item.update({'calories': 105, 'protein': 1.3, 'carbs': 27, 'fats': 0.4})

        normalized.append(item)
    return normalized

@app.route('/parse_text_food', methods=['POST'])
@rate_limit(20)
def parse_text_food():
    try:
        allowed, limit_msg, quota_info = _psh_consume_ai_quota('search')
        if not allowed:
            return jsonify({'error': limit_msg, 'quota': {'used': quota_info['used'], 'limit': quota_info['limit'], 'remaining': quota_info['remaining']}}), 429
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({'error': 'Please send a valid JSON request.'}), 400
        meal_text = data.get('text', '')
        if not isinstance(meal_text, str) or not meal_text.strip():
            return jsonify({'error': 'Please describe the food first.'}), 400
        if len(meal_text) > 1500:
            return jsonify({'error': 'Please keep the food description under 1,500 characters.'}), 413
        prompt = (
            'Parse this meal description into distinct foods: ' + json.dumps(meal_text.strip()) + '. '
            'CRITICAL RULE: Return calories, protein, carbs, and fats for ONLY ONE (1) SINGLE UNIT/SERVING of each food, '
            'and put the requested count in qty. NEVER multiply calories, protein, carbs, or fats by qty — the app multiplies '
            'per-unit values by qty automatically. '
            'Example: for "5 eggs", return {"items":[{"name":"Whole Egg","qty":5,"calories":72,"protein":6.3,"carbs":0.4,"fats":5.0}]} '
            '(72 kcal per 1 egg, NOT 360). '
            'If the user specifies a weight or volume (like "200g paneer" or "250ml milk"), include the weight in the name and set qty to 1 '
            'with nutrition for that exact amount (e.g. {"name":"Paneer (200g)","qty":1,"calories":530,"protein":36,"carbs":7,"fats":40}). '
            'Return ONLY valid JSON: {"items":[{"name":"Food","qty":1,"calories":200,"protein":10,"carbs":25,"fats":6}]}'
        )
        parsed = call_ai_json(prompt)
        if isinstance(parsed, dict) and 'items' in parsed:
            items = parsed['items']
        elif isinstance(parsed, list):
            items = parsed
        else:
            items = [parsed]
        if not isinstance(items, list):
            items = [items]
        items = _normalize_ai_food_items(items)
        return jsonify({'items': items, 'quota': quota_info})
    except Exception:
        app.logger.exception('AI text food analysis failed')
        return jsonify({'error': 'Text food analysis is temporarily unavailable. Please try again later.'}), 502

@app.route('/coach_chat', methods=['POST'])
@rate_limit(15)
def coach_chat():
    try:
        allowed, limit_msg, quota_info = _psh_consume_ai_quota('coach')
        if not allowed:
            return jsonify({'reply': '⚠️ ' + limit_msg, 'error': limit_msg, 'quota': {'used': quota_info['used'], 'limit': quota_info['limit'], 'remaining': quota_info['remaining']}}), 429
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
        reply = call_ai_text(prompt) or 'I could not generate a response. Please try again.'
        return jsonify({'reply': reply, 'quota': quota_info})
    except Exception:
        app.logger.exception('AI coach request failed')
        return jsonify({'reply': 'The AI Coach is temporarily unavailable. Please try again later.'}), 502


def _feedback_db_connect():
    conn = None
    if _database_url:
        try:
            conn = db_connect()
        except Exception as exc:
            app.logger.warning('Primary DATABASE_URL unreachable (%s); falling back to local SQLite.', exc)
            conn = None
    if conn is None:
        db_path = os.environ.get('FEEDBACK_DB_PATH', 'psh_feedback.db').strip() or 'psh_feedback.db'
        conn = sqlite3.connect(db_path, timeout=10)
    if isinstance(conn, sqlite3.Connection):
        db_execute(conn, '''CREATE TABLE IF NOT EXISTS feedback_entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            rating INTEGER NOT NULL,
            tags TEXT NOT NULL DEFAULT '',
            comment TEXT NOT NULL DEFAULT '',
            user_name TEXT NOT NULL DEFAULT 'Guest',
            goal_mode TEXT NOT NULL DEFAULT '',
            platform TEXT NOT NULL DEFAULT 'Web'
        )''')
    else:
        db_execute(conn, '''CREATE TABLE IF NOT EXISTS feedback_entries (
            id BIGSERIAL PRIMARY KEY,
            created_at VARCHAR(40) NOT NULL,
            rating INTEGER NOT NULL,
            tags VARCHAR(400) NOT NULL DEFAULT '',
            comment TEXT NOT NULL DEFAULT '',
            user_name VARCHAR(80) NOT NULL DEFAULT 'Guest',
            goal_mode VARCHAR(30) NOT NULL DEFAULT '',
            platform VARCHAR(40) NOT NULL DEFAULT 'Web'
        )''')
    conn.commit()
    return conn

def _csv_safe(val):
    s = str(val if val is not None else '')
    if s and s[0] in ('=', '+', '-', '@', '\t', '\r'):
        return "'" + s
    return s

@app.route('/api/feedback', methods=['POST'])
@rate_limit(5, 300)
def submit_feedback():
    from datetime import datetime, timezone

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'Please send a valid JSON request.'}), 400

    try:
        rating = int(data.get('rating', 0))
    except (TypeError, ValueError):
        rating = 0
    if rating < 1 or rating > 5:
        return jsonify({'error': 'Please choose a rating between 1 and 5 stars.'}), 400

    comment = str(data.get('comment', '') or '').strip()[:1000]
    raw_tags = data.get('tags', [])
    if not isinstance(raw_tags, list):
        raw_tags = []
    tags = ', '.join(str(t).strip()[:40] for t in raw_tags[:8] if str(t).strip())
    user_name = str(data.get('userName', 'Guest') or 'Guest').strip()[:60]
    goal_mode = str(data.get('goalMode', '') or '').strip()[:20]
    platform = str(data.get('platform', 'Web') or 'Web').strip()[:30]
    created_at = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')

    conn = None
    try:
        conn = _feedback_db_connect()
        db_execute(
            conn,
            'INSERT INTO feedback_entries (created_at, rating, tags, comment, user_name, goal_mode, platform) VALUES (%s, %s, %s, %s, %s, %s, %s)',
            (created_at, rating, tags, comment, user_name, goal_mode, platform),
        )
        conn.commit()
    except Exception:
        if conn is not None:
            conn.rollback()
        app.logger.exception('Saving feedback failed')
        return jsonify({'error': 'Could not save feedback right now. Please try again.'}), 502
    finally:
        if conn is not None:
            conn.close()

    webhook_url = os.environ.get('FEEDBACK_SHEET_WEBHOOK_URL', '').strip()
    if webhook_url.startswith('https://'):
        import urllib.request
        sheet_payload = {
            'timestamp': created_at,
            'rating': rating,
            'tags': tags,
            'comment': comment,
            'userName': user_name,
            'goalMode': goal_mode,
            'platform': platform,
        }
        try:
            req = urllib.request.Request(
                webhook_url,
                data=json.dumps(sheet_payload).encode('utf-8'),
                headers={'Content-Type': 'application/json'},
                method='POST',
            )
            with urllib.request.urlopen(req, timeout=8) as _resp:
                pass
        except Exception:
            app.logger.exception('Google Sheet feedback sync failed (entry still saved locally)')

    return jsonify({'saved': True})

def _verify_admin_feedback_key(supplied):
    import hmac
    expected = os.environ.get('ADMIN_FEEDBACK_KEY', '').strip()
    if not expected or not supplied:
        return False
    return hmac.compare_digest(str(supplied).strip(), expected)

@app.route('/admin/feedback', methods=['GET', 'POST'])
def admin_feedback():
    import html as _html
    expected = os.environ.get('ADMIN_FEEDBACK_KEY', '').strip()

    base_css = (
        "body{margin:0;background:#08080a;color:#fafafa;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;padding:20px 14px 48px;}"
        ".wrap{max-width:680px;margin:0 auto;}"
        ".card{background:#141418;border:1px solid rgba(255,255,255,.09);border-radius:20px;padding:18px;margin-bottom:14px;}"
        ".btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;background:linear-gradient(135deg,#ef4444,#b91c1c);color:#fff;border:none;border-radius:12px;padding:11px 16px;font-weight:800;font-size:14px;cursor:pointer;text-decoration:none;}"
        ".inp{width:100%;box-sizing:border-box;background:#09090c;border:1px solid rgba(255,255,255,.12);color:#fff;border-radius:12px;padding:12px 14px;font-size:15px;margin:10px 0 14px;}"
        ".muted{color:#a1a1aa;font-size:13px;}"
        ".stats{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-bottom:14px;}"
        ".stat{background:#141418;border:1px solid rgba(255,255,255,.08);border-radius:16px;padding:14px;text-align:center;}"
        ".stat strong{display:block;font-size:22px;margin-top:4px;}"
        ".stars{color:#fbbf24;font-weight:800;letter-spacing:1px;}"
        ".pill{display:inline-block;background:rgba(239,68,68,.14);border:1px solid rgba(239,68,68,.3);color:#fca5a5;border-radius:999px;padding:3px 9px;font-size:11px;font-weight:700;margin-right:4px;margin-top:4px;}"
    )

    if not expected:
        page = (
            f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>PSH Diet Feedback Admin</title><style>{base_css}</style></head><body><div class='wrap'><div class='card'>"
            "<h2>Setup Required</h2><p class='muted'>Add an environment variable named <strong>ADMIN_FEEDBACK_KEY</strong> in your Render dashboard (choose any secret password you want), save, and reload this page.</p>"
            "<p style='margin-top:14px;'><a class='btn' href='/'>Back to PSH Diet</a></p></div></div></body></html>"
        )
        return make_response(page, 200, {'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store'})

    supplied_key = request.form.get('key', '') if request.method == 'POST' else ''
    if not _verify_admin_feedback_key(supplied_key):
        err_html = "<p style='color:#f87171;font-size:13px;font-weight:700;margin:0 0 8px;'>Incorrect admin password.</p>" if request.method == 'POST' else ''
        page = (
            f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>PSH Diet Feedback Admin</title><style>{base_css}</style></head><body><div class='wrap'><div class='card'>"
            "<h2 style='margin:0 0 6px;'>PSH Diet — Reviews Admin</h2>"
            "<p class='muted' style='margin:0 0 10px;'>Enter your Render <code>ADMIN_FEEDBACK_KEY</code> password to view ratings and export CSV.</p>"
            f"{err_html}"
            "<form method='POST' action='/admin/feedback'>"
            "<input class='inp' type='password' name='key' placeholder='Admin password' required autofocus>"
            "<button class='btn' type='submit' style='width:100%;'>Open Reviews Dashboard</button>"
            "</form></div></div></body></html>"
        )
        return make_response(page, 200, {'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store'})

    rows = []
    conn = None
    try:
        conn = _feedback_db_connect()
        rows = db_execute(
            conn,
            'SELECT id, created_at, rating, tags, comment, user_name, goal_mode, platform FROM feedback_entries ORDER BY id DESC LIMIT 500'
        ).fetchall()
    except Exception:
        app.logger.exception('Reading feedback entries failed')
    finally:
        if conn is not None:
            conn.close()

    total = len(rows)
    avg = (sum(int(r[2]) for r in rows) / total) if total else 0.0
    five_star = sum(1 for r in rows if int(r[2]) == 5)
    safe_key = _html.escape(supplied_key, quote=True)

    cards_html = ''
    if not rows:
        cards_html = "<div class='card'><p class='muted' style='margin:0;'>No ratings submitted yet. Tap ★ Rate App on PSH Diet to test it!</p></div>"
    else:
        for r in rows:
            _, ts, rating, tags, comment, uname, gmode, plat = r
            stars_str = '★' * int(rating) + '☆' * (5 - int(rating))
            tag_pills = ''.join(
                f"<span class='pill'>{_html.escape(t.strip())}</span>"
                for t in str(tags or '').split(',') if t.strip()
            )
            comment_block = (
                f"<p style='margin:10px 0 0;font-size:14px;line-height:1.5;color:#e4e4e7;white-space:pre-wrap;'>{_html.escape(str(comment))}</p>"
                if str(comment or '').strip() else ''
            )
            meta_bits = [str(uname or 'Guest')]
            if gmode:
                meta_bits.append(str(gmode))
            if plat:
                meta_bits.append(str(plat))
            meta_str = ' • '.join(_html.escape(x) for x in meta_bits)
            tag_block = f"<div style='margin-top:6px;'>{tag_pills}</div>" if tag_pills else ''
            cards_html += (
                "<div class='card'>"
                f"<div style='display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;'>"
                f"<span class='stars'>{stars_str} ({int(rating)}/5)</span>"
                f"<span class='muted'>{_html.escape(str(ts))}</span></div>"
                f"<div class='muted' style='margin-top:4px;font-weight:700;color:#d4d4d8;'>{meta_str}</div>"
                f"{tag_block}"
                f"{comment_block}"
                "</div>"
            )

    storage_note = 'PostgreSQL / configured database' if _database_url else 'Local SQLite (export CSV regularly or set DATABASE_URL for permanent storage)'
    page = (
        f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>PSH Diet Feedback Admin</title><style>{base_css}</style></head><body><div class='wrap'>"
        "<div style='display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:14px;'>"
        "<div><h2 style='margin:0;'>PSH Diet Reviews</h2><div class='muted'>" + _html.escape(storage_note) + "</div></div>"
        "<form method='POST' action='/admin/feedback.csv' style='margin:0;'>"
        f"<input type='hidden' name='key' value='{safe_key}'>"
        "<button class='btn' type='submit'>⬇ Export CSV (Google Sheets)</button>"
        "</form></div>"
        "<div class='stats'>"
        f"<div class='stat'><span class='muted'>Total</span><strong>{total}</strong></div>"
        f"<div class='stat'><span class='muted'>Average</span><strong style='color:#fbbf24;'>{avg:.1f} ★</strong></div>"
        f"<div class='stat'><span class='muted'>5-Star</span><strong style='color:#4ade80;'>{five_star}</strong></div>"
        "</div>"
        f"{cards_html}"
        "</div></body></html>"
    )
    return make_response(page, 200, {'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store'})

@app.route('/admin/feedback.csv', methods=['POST'])
def admin_feedback_csv():
    import csv
    from io import StringIO

    if not _verify_admin_feedback_key(request.form.get('key', '')):
        return jsonify({'error': 'Unauthorized'}), 401

    rows = []
    conn = None
    try:
        conn = _feedback_db_connect()
        rows = db_execute(
            conn,
            'SELECT created_at, rating, tags, comment, user_name, goal_mode, platform FROM feedback_entries ORDER BY id DESC'
        ).fetchall()
    finally:
        if conn is not None:
            conn.close()

    buf = StringIO()
    writer = csv.writer(buf)
    writer.writerow(['Timestamp', 'Rating', 'Tags', 'Comment', 'User Name', 'Goal', 'Platform'])
    for r in rows:
        writer.writerow([_csv_safe(col) for col in r])

    resp = make_response(buf.getvalue(), 200)
    resp.headers['Content-Type'] = 'text/csv; charset=utf-8'
    resp.headers['Content-Disposition'] = 'attachment; filename="psh-diet-reviews.csv"'
    resp.headers['Cache-Control'] = 'no-store'
    return resp



# ==============================================================================
# PSH DIET v1 LIVE: EMAIL OTP AUTH (BREVO + POSTGRESQL), HIDDEN USER IDs,
# LIVE PRESENCE & SEPARATE WEB-ONLY OWNER ADMIN BOARD
# ==============================================================================
import hashlib as _psh_hashlib
import hmac as _psh_hmac
import secrets as _psh_secrets
import urllib.request as _psh_urlreq
import urllib.error as _psh_urlerr

_psh_auth_lock = threading.Lock()
_psh_auth_db_ready = False
_PSH_UID_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'

def _psh_auth_db_connect():
    if _database_url:
        try:
            if _database_url.startswith('sqlite:///'):
                conn = sqlite3.connect(_database_url[len('sqlite:///'):])
                return conn
            if _database_url.startswith(('postgresql://', 'postgresql+psycopg://')):
                url = _database_url.replace('postgresql+psycopg://', 'postgresql://', 1)
                try:
                    import psycopg
                    from psycopg.rows import tuple_row
                    return psycopg.connect(url, row_factory=tuple_row)
                except ImportError:
                    import psycopg2
                    return psycopg2.connect(url)
        except Exception as e:
            logging.warning('Auth DB fallback to local SQLite: %s', e)
    return sqlite3.connect(os.environ.get('PSH_AUTH_SQLITE_PATH', 'psh_auth_v1.db'))

def _psh_auth_exec(conn, sql, params=()):
    if isinstance(conn, sqlite3.Connection):
        return conn.execute(sql.replace('%s', '?'), params)
    cur = conn.cursor()
    cur.execute(sql, params)
    return cur

def _ensure_psh_auth_tables():
    global _psh_auth_db_ready
    if _psh_auth_db_ready:
        return
    with _psh_auth_lock:
        if _psh_auth_db_ready:
            return
        conn = _psh_auth_db_connect()
        try:
            _psh_auth_exec(conn, """CREATE TABLE IF NOT EXISTS psh_otp_users (
                uid VARCHAR(20) PRIMARY KEY,
                email VARCHAR(180) NOT NULL UNIQUE,
                name VARCHAR(80) NOT NULL DEFAULT '',
                age_consent VARCHAR(32) NOT NULL DEFAULT '18+',
                platform VARCHAR(16) NOT NULL DEFAULT 'WEB',
                status VARCHAR(16) NOT NULL DEFAULT 'active',
                suspended_until DOUBLE PRECISION NOT NULL DEFAULT 0,
                created_at DOUBLE PRECISION NOT NULL,
                last_seen DOUBLE PRECISION NOT NULL
            )""")
            _psh_auth_exec(conn, """CREATE TABLE IF NOT EXISTS psh_otp_codes (
                email VARCHAR(180) NOT NULL,
                purpose VARCHAR(16) NOT NULL,
                code_hash VARCHAR(128) NOT NULL,
                expires_at DOUBLE PRECISION NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                created_at DOUBLE PRECISION NOT NULL,
                PRIMARY KEY (email, purpose)
            )""")
            _psh_auth_exec(conn, """CREATE TABLE IF NOT EXISTS psh_auth_sessions (
                token_hash VARCHAR(128) PRIMARY KEY,
                uid VARCHAR(20) NOT NULL,
                is_admin INTEGER NOT NULL DEFAULT 0,
                created_at DOUBLE PRECISION NOT NULL,
                expires_at DOUBLE PRECISION NOT NULL
            )""")
            conn.commit()
            _psh_auth_db_ready = True
        finally:
            conn.close()

def _psh_sha256(val):
    return _psh_hashlib.sha256((_secret_key + '|' + str(val)).encode('utf-8')).hexdigest()

def _psh_gen_uid(conn):
    for _ in range(12):
        uid = 'PSH-' + ''.join(_psh_secrets.choice(_PSH_UID_ALPHABET) for _ in range(6))
        row = _psh_auth_exec(conn, 'SELECT 1 FROM psh_otp_users WHERE uid = %s', (uid,)).fetchone()
        if not row:
            return uid
    return 'PSH-' + _psh_secrets.token_hex(4).upper()

def _psh_send_brevo_otp(to_email, code, is_admin=False):
    import requests as _psh_requests
    subj = 'PSH Diet Admin Sign-in Code' if is_admin else 'PSH Diet Sign-in Code'
    text_body = (
        f'Hi,\n\nYour PSH Diet 6-digit login code is: {code}\n\n'
        'This code is valid for 5 minutes. If you did not request this, you can ignore this message.\n\n'
        '— PSH Diet (prksh.fitness)'
    )
    html_body = (
        "<div style='font-family:Arial,sans-serif;color:#111111;background:#ffffff;padding:18px;line-height:1.5;'>"
        "<p style='margin:0 0 10px;'>Hi,</p>"
        f"<p style='margin:0 0 12px;'>Your PSH Diet 6-digit login code is: <strong style='font-size:20px;letter-spacing:3px;'>{code}</strong></p>"
        "<p style='margin:0 0 12px;color:#555555;font-size:13px;'>This code is valid for 5 minutes. If you did not request this, you can ignore this email.</p>"
        "<p style='margin:0;color:#555555;font-size:13px;'>— PSH Diet</p>"
        "</div>"
    )

    sender_email = (
        os.environ.get('OTP_SENDER_EMAIL', '').strip()
        or os.environ.get('ADMIN_EMAIL', '').strip()
    )
    attempted = []
    last_err = ''

    # Provider 1 (Primary): Google Apps Script Gmail HTTPS Bridge (~100/day free, port 443)
    gas_url = os.environ.get('GAS_OTP_WEBHOOK_URL', '').strip()
    gas_secret = os.environ.get('GAS_OTP_SECRET', '').strip()
    if gas_url and gas_secret:
        attempted.append('gmail_https')
        try:
            r = _psh_requests.post(
                gas_url,
                json={
                    'secret': gas_secret,
                    'to': to_email,
                    'subject': subj,
                    'text': text_body,
                    'html': html_body,
                    'sender_name': 'PSH Diet'
                },
                headers={'Content-Type': 'application/json', 'Accept': 'application/json'},
                timeout=15,
                allow_redirects=True
            )
            raw = (r.text or '').strip()
            print(f'[OTP] GAS status={r.status_code} body={raw[:160]}', flush=True)
            try:
                jdata = r.json()
            except Exception:
                jdata = {}
            if 200 <= r.status_code < 300 and isinstance(jdata, dict) and jdata.get('ok') is True:
                return True, ''
            if raw.lower().startswith('<!doctype') or '<html' in raw.lower():
                last_err = 'Gmail script returned HTML (set Web app access to Anyone)'
            else:
                last_err = 'Gmail bridge error: ' + str((jdata.get('error') if isinstance(jdata, dict) else '') or r.status_code)
            print(f'[OTP] GAS failover triggered: {last_err}', flush=True)
        except Exception as e:
            last_err = 'Gmail bridge unreachable'
            print(f'[OTP] GAS exception (failing over): {e}', flush=True)
    else:
        print(f'[OTP] GAS skipped (url_set={bool(gas_url)} secret_set={bool(gas_secret)})', flush=True)

    # Provider 2 (Automatic Failover): Brevo Transactional HTTPS API (~300/day free, port 443)
    api_key = os.environ.get('BREVO_API_KEY', '').strip()
    if api_key and sender_email:
        attempted.append('brevo')
        try:
            r = _psh_requests.post(
                'https://api.brevo.com/v3/smtp/email',
                json={
                    'sender': {'name': 'PSH Diet', 'email': sender_email},
                    'to': [{'email': to_email}],
                    'subject': subj,
                    'textContent': text_body,
                    'htmlContent': html_body
                },
                headers={'api-key': api_key, 'Content-Type': 'application/json', 'Accept': 'application/json'},
                timeout=15
            )
            raw = (r.text or '').strip()
            print(f'[OTP] Brevo status={r.status_code} body={raw[:160]}', flush=True)
            if 200 <= r.status_code < 300:
                return True, ''
            last_err = f'Brevo returned status {r.status_code}'
        except Exception as e:
            print(f'[OTP] Brevo exception: {e}', flush=True)
            last_err = 'Could not connect to email service.'
    else:
        print(f'[OTP] Brevo skipped (key_set={bool(api_key)} sender_set={bool(sender_email)})', flush=True)

    if not attempted:
        return False, 'Email OTP service is not configured yet on the server.'
    return False, last_err or 'Could not deliver OTP email right now.'

def _psh_effective_status(conn, uid, status, suspended_until):
    now = time.time()
    if status == 'suspended' and suspended_until and now >= float(suspended_until):
        _psh_auth_exec(conn, "UPDATE psh_otp_users SET status = 'active', suspended_until = 0 WHERE uid = %s", (uid,))
        conn.commit()
        return 'active', 0
    return status, float(suspended_until or 0)

def _psh_current_user(conn):
    raw_tok = (request.cookies.get('psh_user_sess') or '').strip()
    if not raw_tok:
        return None
    th = _psh_sha256(raw_tok)
    now = time.time()
    row = _psh_auth_exec(
        conn,
        'SELECT u.uid, u.email, u.name, u.status, u.suspended_until, u.platform '
        'FROM psh_auth_sessions s JOIN psh_otp_users u ON s.uid = u.uid '
        'WHERE s.token_hash = %s AND s.is_admin = 0 AND s.expires_at > %s',
        (th, now)
    ).fetchone()
    if not row:
        return None
    uid, email, name, status, susp_until, plat = row
    status, susp_until = _psh_effective_status(conn, uid, status, susp_until)
    return {'uid': uid, 'email': email, 'name': name, 'status': status, 'suspended_until': susp_until, 'platform': plat}

def _psh_issue_otp(conn, email, purpose):
    now = time.time()
    prev = _psh_auth_exec(conn, 'SELECT created_at FROM psh_otp_codes WHERE email = %s AND purpose = %s', (email, purpose)).fetchone()
    if prev and (now - float(prev[0])) < 25:
        return None, 'Please wait 25 seconds before requesting another OTP.'
    code = f'{_psh_secrets.randbelow(900000) + 100000:06d}'
    ch = _psh_sha256(email + ':' + purpose + ':' + code)
    _psh_auth_exec(conn, 'DELETE FROM psh_otp_codes WHERE email = %s AND purpose = %s', (email, purpose))
    _psh_auth_exec(
        conn,
        'INSERT INTO psh_otp_codes (email, purpose, code_hash, expires_at, attempts, created_at) VALUES (%s, %s, %s, %s, 0, %s)',
        (email, purpose, ch, now + 300, now)
    )
    conn.commit()
    return code, ''

def _psh_verify_otp_code(conn, email, purpose, code):
    now = time.time()
    row = _psh_auth_exec(
        conn,
        'SELECT code_hash, expires_at, attempts FROM psh_otp_codes WHERE email = %s AND purpose = %s',
        (email, purpose)
    ).fetchone()
    if not row:
        return False, 'No active OTP found. Please request a new code.'
    code_hash, expires_at, attempts = row
    if now > float(expires_at):
        _psh_auth_exec(conn, 'DELETE FROM psh_otp_codes WHERE email = %s AND purpose = %s', (email, purpose))
        conn.commit()
        return False, 'OTP expired. Please request a new code.'
    if int(attempts) >= 5:
        _psh_auth_exec(conn, 'DELETE FROM psh_otp_codes WHERE email = %s AND purpose = %s', (email, purpose))
        conn.commit()
        return False, 'Too many wrong attempts. Please request a new code.'
    cand = _psh_sha256(email + ':' + purpose + ':' + str(code).strip())
    if not _psh_hmac.compare_digest(cand, str(code_hash)):
        _psh_auth_exec(conn, 'UPDATE psh_otp_codes SET attempts = attempts + 1 WHERE email = %s AND purpose = %s', (email, purpose))
        conn.commit()
        return False, 'Invalid 6-digit OTP.'
    _psh_auth_exec(conn, 'DELETE FROM psh_otp_codes WHERE email = %s AND purpose = %s', (email, purpose))
    conn.commit()
    return True, ''

@app.route('/api/otp/me', methods=['GET'])
def psh_otp_me():
    _ensure_psh_auth_tables()
    conn = _psh_auth_db_connect()
    try:
        u = _psh_current_user(conn)
        if not u:
            return jsonify({'authenticated': False}), 200
        if u['status'] in ('banned', 'suspended'):
            return jsonify({'authenticated': False, 'status': u['status'], 'suspended_until': u['suspended_until']}), 200
        return jsonify({'authenticated': True, 'email': u['email'], 'name': u['name'], 'status': 'active'}), 200
    finally:
        conn.close()

@app.route('/api/otp/send', methods=['POST'])
def psh_otp_send():
    _ensure_psh_auth_tables()
    data = request.get_json(silent=True) or {}
    email = str(data.get('email') or '').strip().lower()
    if not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email) or len(email) > 160:
        return jsonify({'error': 'Enter a valid email address.'}), 400
    conn = _psh_auth_db_connect()
    try:
        existing = _psh_auth_exec(conn, 'SELECT uid, status, suspended_until FROM psh_otp_users WHERE email = %s', (email,)).fetchone()
        if existing:
            st, su = _psh_effective_status(conn, existing[0], existing[1], existing[2])
            if st in ('banned', 'suspended'):
                return jsonify({'error': 'This account is currently restricted.', 'status': st, 'suspended_until': su}), 403
        code, err = _psh_issue_otp(conn, email, 'user')
        if err:
            return jsonify({'error': err}), 429
        ok, send_err = _psh_send_brevo_otp(email, code, is_admin=False)
        if not ok:
            return jsonify({'error': send_err}), 502
        return jsonify({'ok': True}), 200
    finally:
        conn.close()

@app.route('/api/otp/verify', methods=['POST'])
def psh_otp_verify():
    _ensure_psh_auth_tables()
    data = request.get_json(silent=True) or {}
    email = str(data.get('email') or '').strip().lower()
    code = str(data.get('code') or '').strip()
    name = str(data.get('name') or '').strip()[:60]
    age_consent = 'under18_parent' if data.get('age_consent') == 'under18_parent' else '18+'
    platform = 'APK' if str(data.get('platform') or '').upper() == 'APK' else 'WEB'
    if not email or not code:
        return jsonify({'error': 'Email and 6-digit code are required.'}), 400
    conn = _psh_auth_db_connect()
    try:
        ok, err = _psh_verify_otp_code(conn, email, 'user', code)
        if not ok:
            return jsonify({'error': err}), 400
        now = time.time()
        row = _psh_auth_exec(conn, 'SELECT uid, name, status, suspended_until FROM psh_otp_users WHERE email = %s', (email,)).fetchone()
        if row:
            uid, cur_name, st, su = row
            st, su = _psh_effective_status(conn, uid, st, su)
            if st in ('banned', 'suspended'):
                return jsonify({'error': 'Account restricted.', 'status': st, 'suspended_until': su}), 403
            final_name = name or cur_name or email.split('@')[0]
            _psh_auth_exec(
                conn,
                'UPDATE psh_otp_users SET name = %s, platform = %s, last_seen = %s WHERE uid = %s',
                (final_name, platform, now, uid)
            )
        else:
            uid = _psh_gen_uid(conn)
            final_name = name or email.split('@')[0]
            _psh_auth_exec(
                conn,
                'INSERT INTO psh_otp_users (uid, email, name, age_consent, platform, status, suspended_until, created_at, last_seen) '
                'VALUES (%s, %s, %s, %s, %s, %s, 0, %s, %s)',
                (uid, email, final_name, age_consent, platform, 'active', now, now)
            )
        raw_tok = _psh_secrets.token_urlsafe(32)
        _psh_auth_exec(
            conn,
            'INSERT INTO psh_auth_sessions (token_hash, uid, is_admin, created_at, expires_at) VALUES (%s, %s, 0, %s, %s)',
            (_psh_sha256(raw_tok), uid, now, now + 60 * 60 * 24 * 180)
        )
        conn.commit()
        resp = make_response(jsonify({'ok': True, 'email': email, 'name': final_name}), 200)
        resp.set_cookie(
            'psh_user_sess', raw_tok,
            max_age=60 * 60 * 24 * 180, httponly=True,
            secure=app.config['SESSION_COOKIE_SECURE'], samesite='Lax'
        )
        return resp
    finally:
        conn.close()

@app.route('/api/otp/logout', methods=['POST'])
def psh_otp_logout():
    _ensure_psh_auth_tables()
    raw_tok = (request.cookies.get('psh_user_sess') or '').strip()
    if raw_tok:
        conn = _psh_auth_db_connect()
        try:
            _psh_auth_exec(conn, 'DELETE FROM psh_auth_sessions WHERE token_hash = %s AND is_admin = 0', (_psh_sha256(raw_tok),))
            conn.commit()
        finally:
            conn.close()
    resp = make_response(jsonify({'ok': True}), 200)
    resp.set_cookie(
        'psh_user_sess', '',
        max_age=0, expires=0, httponly=True,
        secure=app.config['SESSION_COOKIE_SECURE'], samesite='Lax'
    )
    return resp

@app.route('/api/presence/ping', methods=['POST'])
def psh_presence_ping():
    _ensure_psh_auth_tables()
    data = request.get_json(silent=True) or {}
    ua = request.headers.get('User-Agent', '')
    plat = 'APK' if (str(data.get('platform') or '').upper() == 'APK' or 'PSH-Diet-APK' in ua or ' wv)' in ua) else 'WEB'
    conn = _psh_auth_db_connect()
    try:
        u = _psh_current_user(conn)
        if not u:
            return jsonify({'ok': False}), 200
        if u['status'] in ('banned', 'suspended'):
            return jsonify({'ok': False, 'status': u['status'], 'suspended_until': u['suspended_until']}), 200
        _psh_auth_exec(conn, 'UPDATE psh_otp_users SET last_seen = %s, platform = %s WHERE uid = %s', (time.time(), plat, u['uid']))
        conn.commit()
        return jsonify({'ok': True, 'status': 'active'}), 200
    finally:
        conn.close()

# --- SEPARATE WEB-ONLY OWNER ADMIN BOARD (ZERO SECRETS IN GITHUB, NEVER IN APK) ---
_PSH_ADMIN_SLUG = re.sub(r'[^a-zA-Z0-9_-]', '', os.environ.get('ADMIN_ROUTE_SLUG', '').strip())

def _psh_is_apk_request():
    ua = request.headers.get('User-Agent', '')
    return ('PSH-Diet-APK' in ua) or ('; wv)' in ua)

def _psh_verify_admin_cookie(conn):
    raw_tok = (request.cookies.get('psh_admin_sess') or '').strip()
    if not raw_tok:
        return False
    row = _psh_auth_exec(
        conn,
        'SELECT 1 FROM psh_auth_sessions WHERE token_hash = %s AND is_admin = 1 AND expires_at > %s',
        (_psh_sha256(raw_tok), time.time())
    ).fetchone()
    return bool(row)

if _PSH_ADMIN_SLUG:
    _ADMIN_PAGE_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<title>PSH Diet — Owner Admin</title>
<style>
  :root { --bg:#070709; --s:#111115; --s2:#18181f; --b:rgba(255,255,255,0.09); --t:#fafafa; --m:#9ca3af; --r:#ef4444; }
  * { box-sizing:border-box; margin:0; padding:0; }
  @keyframes admSpin { to { transform:rotate(360deg); } }
  @keyframes admSlideInR {
    from { opacity:0; transform:translate3d(24px,0,0) scale(0.985); }
    to { opacity:1; transform:translate3d(0,0,0) scale(1); }
  }
  @keyframes admSlideInL {
    from { opacity:0; transform:translate3d(-24px,0,0) scale(0.985); }
    to { opacity:1; transform:translate3d(0,0,0) scale(1); }
  }
  @keyframes admFadeUp {
    from { opacity:0; transform:translate3d(0,14px,0); }
    to { opacity:1; transform:translate3d(0,0,0); }
  }
  body { font-family:-apple-system,BlinkMacSystemFont,Inter,Segoe UI,Roboto,sans-serif; background:radial-gradient(circle at 50% -10%, rgba(239,68,68,0.14), transparent 44%), var(--bg); color:var(--t); min-height:100vh; padding:1rem; display:flex; justify-content:center; }
  .wrap { width:100%; max-width:520px; }
  .hdr { display:flex; justify-content:space-between; align-items:center; padding-bottom:0.85rem; border-bottom:1px solid var(--b); margin-bottom:1rem; }
  .card { background:var(--s); border:1px solid var(--b); border-radius:18px; padding:1.15rem; box-shadow:0 22px 54px rgba(0,0,0,0.55); overflow:hidden; animation:admFadeUp 0.35s cubic-bezier(0.22,1,0.36,1) both; }
  .bars { display:flex; gap:6px; margin:0.45rem 0 0.95rem; }
  .bar { flex:1; height:4px; border-radius:999px; background:rgba(255,255,255,0.1); overflow:hidden; }
  .bar > i { display:block; height:100%; width:0%; border-radius:999px; background:linear-gradient(90deg,#ef4444,#f87171); box-shadow:0 0 10px rgba(239,68,68,0.55); transition:width 0.4s cubic-bezier(0.22,1,0.36,1); }
  .bar.on > i { width:100%; }
  .pane { display:none; will-change:transform,opacity; }
  .pane.on { display:block; }
  .pane.fwd { animation:admSlideInR 0.35s cubic-bezier(0.22,1,0.36,1) both; }
  .pane.bck { animation:admSlideInL 0.35s cubic-bezier(0.22,1,0.36,1) both; }
  .lbl { display:block; font-size:0.7rem; font-weight:800; color:#a1a1aa; text-transform:uppercase; letter-spacing:0.05em; margin-bottom:0.35rem; }
  .inp { width:100%; background:#09090c; color:#fff; border:1px solid rgba(255,255,255,0.12); border-radius:11px; padding:0.74rem 0.85rem; font-size:0.88rem; outline:none; transition:border-color 0.2s ease, box-shadow 0.2s ease; }
  .inp:focus { border-color:rgba(239,68,68,0.65); box-shadow:0 0 0 3px rgba(239,68,68,0.14); }
  .btn { width:100%; padding:0.8rem; border-radius:11px; border:none; background:linear-gradient(135deg,#ef4444,#dc2626); color:#fff; font-size:0.84rem; font-weight:800; cursor:pointer; margin-top:0.75rem; transition:transform 0.16s ease, opacity 0.2s ease, background 0.25s ease; }
  .btn:active:not(:disabled) { transform:scale(0.985); }
  .btn:disabled { opacity:0.78; cursor:wait; }
  .btn.ok { background:linear-gradient(135deg,#22c55e,#16a34a); }
  .sbtn { width:100%; padding:0.55rem; border-radius:10px; border:1px solid rgba(255,255,255,0.11); background:transparent; color:#a1a1aa; font-size:0.74rem; font-weight:700; cursor:pointer; margin-top:0.5rem; }
  .spin { display:inline-block; width:13px; height:13px; border:2px solid rgba(255,255,255,0.34); border-top-color:#fff; border-radius:50%; animation:admSpin 0.68s linear infinite; vertical-align:-2px; margin-right:7px; }
  .note { background:rgba(34,197,94,0.11); border:1px solid rgba(34,197,94,0.32); color:#86efac; border-radius:10px; padding:0.58rem 0.72rem; font-size:0.74rem; margin-bottom:0.72rem; line-height:1.4; }
  #dashBox.on { animation:admFadeUp 0.38s cubic-bezier(0.22,1,0.36,1) both; }
  .kpis { display:grid; grid-template-columns:1fr 1fr; gap:0.55rem; margin-bottom:0.85rem; }
  .kpi { background:var(--s); border:1px solid var(--b); border-radius:14px; padding:0.75rem; }
  .kpi-v { font-size:1.4rem; font-weight:900; margin-top:3px; font-variant-numeric:tabular-nums; }
  .dot { width:8px; height:8px; border-radius:50%; background:#22c55e; display:inline-block; box-shadow:0 0 8px #22c55e; margin-right:5px; }
  .urow { background:var(--s); border:1px solid var(--b); border-radius:14px; padding:0.8rem; margin-bottom:0.6rem; }
  .urow.suspended { border-color:rgba(245,158,11,0.45); }
  .urow.banned { border-color:rgba(239,68,68,0.48); }
  .uid { font-family:monospace; font-size:0.68rem; font-weight:800; color:#fca5a5; background:rgba(239,68,68,0.13); border:1px solid rgba(239,68,68,0.3); padding:2px 7px; border-radius:6px; }
  .bdg { font-size:0.62rem; font-weight:800; padding:2px 7px; border-radius:6px; text-transform:uppercase; }
  .acts { display:flex; gap:6px; margin-top:0.6rem; }
  .abtn { flex:1; padding:0.46rem; border-radius:9px; border:1px solid rgba(255,255,255,0.12); background:var(--s2); color:#e4e4e7; font-size:0.72rem; font-weight:800; cursor:pointer; }
  .abtn.w { border-color:rgba(245,158,11,0.42); color:#fde68a; background:rgba(245,158,11,0.1); }
  .abtn.d { border-color:rgba(239,68,68,0.44); color:#fca5a5; background:rgba(239,68,68,0.12); }
  .abtn.g { border-color:rgba(34,197,94,0.42); color:#86efac; background:rgba(34,197,94,0.1); }
  .err { color:#fca5a5; font-size:0.75rem; margin-top:0.6rem; display:none; padding:0.5rem 0.68rem; border-radius:10px; background:rgba(239,68,68,0.1); border:1px solid rgba(239,68,68,0.28); animation:admSlideInR 0.25s ease both; }
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div>
      <div style="font-size:1rem; font-weight:800;">PSH Diet Admin</div>
      <div style="font-size:0.7rem; color:var(--m);">Web-Only Owner Console</div>
    </div>
    <div style="display:flex; gap:6px; align-items:center;">
      <button type="button" id="btnRefresh" style="display:none; padding:0.4rem 0.72rem; border-radius:999px; border:1px solid rgba(255,255,255,0.12); background:var(--s2); color:#e4e4e7; font-size:0.72rem; font-weight:700; cursor:pointer;">Refresh</button>
      <button type="button" id="btnAdmLogout" style="display:none; padding:0.4rem 0.72rem; border-radius:999px; border:1px solid rgba(239,68,68,0.42); background:rgba(239,68,68,0.12); color:#fca5a5; font-size:0.72rem; font-weight:700; cursor:pointer;">Log Out</button>
    </div>
  </div>

  <div id="gateBox" class="card" style="display:none;">
    <div style="font-size:0.66rem; font-weight:800; letter-spacing:0.08em; text-transform:uppercase; color:#fca5a5;">3-Step Owner Verification</div>
    <div class="bars" aria-hidden="true">
      <div class="bar on" id="ab1"><i></i></div>
      <div class="bar" id="ab2"><i></i></div>
      <div class="bar" id="ab3"><i></i></div>
    </div>

    <div id="s1" class="pane on">
      <label class="lbl" for="aEmail">Step 1 • Authorized Admin Email</label>
      <input type="email" id="aEmail" class="inp" placeholder="Enter authorized admin email" autocomplete="off">
      <button type="button" id="bSend" class="btn">Send Admin OTP</button>
    </div>

    <div id="s2" class="pane">
      <div id="aSentNote" class="note">6-digit verification code sent to your inbox.</div>
      <label class="lbl" for="aOtp">Step 2 • 6-Digit Email OTP</label>
      <input type="text" id="aOtp" class="inp" maxlength="6" inputmode="numeric" autocomplete="one-time-code" placeholder="••••••" style="letter-spacing:0.28em; font-weight:800; font-size:1.05rem; text-align:center;">
      <button type="button" id="bOtp" class="btn">Verify OTP &rarr;</button>
      <button type="button" id="bBack1" class="sbtn">&larr; Change Email</button>
    </div>

    <div id="s3" class="pane">
      <div class="note">OTP verified. Complete final pass-name check.</div>
      <label class="lbl" for="aName">Step 3 • Verification Name</label>
      <input type="text" id="aName" class="inp" placeholder="Enter verification name" autocomplete="off">
      <button type="button" id="bName" class="btn">Unlock Admin Board</button>
    </div>

    <div id="aErr" class="err"></div>
  </div>

  <div id="dashBox" style="display:none;">
    <div class="kpis">
      <div class="kpi">
        <div style="font-size:0.66rem; font-weight:800; color:var(--m); text-transform:uppercase;"><span class="dot"></span>Live Now</div>
        <div class="kpi-v" id="kLive">0</div>
        <div style="font-size:0.69rem; color:var(--m); margin-top:2px;" id="kSplit">0 Web • 0 APK</div>
      </div>
      <div class="kpi">
        <div style="font-size:0.66rem; font-weight:800; color:var(--m); text-transform:uppercase;">Signed-Up Users</div>
        <div class="kpi-v" id="kTotal">0</div>
        <div style="font-size:0.69rem; color:var(--m); margin-top:2px;">Hidden IDs Active</div>
      </div>
    </div>
    <input type="text" id="aSearch" class="inp" placeholder="Search hidden ID, name, or email..." style="margin-bottom:0.75rem;">
    <div id="uList"></div>
  </div>
</div>
<script>
(function(){
  var SLUG = __ADMIN_SLUG_JSON__;
  var BASE = '/api/_adm/' + SLUG;
  var allUsers = [];
  var aEmailVal = '';
  function setErr(m){ var e=document.getElementById('aErr'); e.textContent=m||''; e.style.display=m?'block':'none'; }
  function esc(s){ return String(s||'').replace(/[&<>"']/g,function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }
  function btnBusy(btn, busy, text){
    if(!btn) return;
    btn.disabled = !!busy;
    btn.classList.remove('ok');
    btn.innerHTML = busy ? ('<span class="spin"></span>' + text) : text;
  }
  function btnOk(btn, text){
    if(!btn) return;
    btn.disabled = true;
    btn.classList.add('ok');
    btn.textContent = '✓ ' + text;
  }
  function goStep(n, dir){
    setErr('');
    ['s1','s2','s3'].forEach(function(id, idx){
      var el = document.getElementById(id);
      if(!el) return;
      el.classList.remove('on','fwd','bck');
      if(idx + 1 === n){
        void el.offsetWidth;
        el.classList.add('on', dir === 'back' ? 'bck' : 'fwd');
      }
    });
    document.getElementById('ab2').classList.toggle('on', n >= 2);
    document.getElementById('ab3').classList.toggle('on', n >= 3);
    setTimeout(function(){
      var focusEl = n === 1 ? document.getElementById('aEmail') : (n === 2 ? document.getElementById('aOtp') : document.getElementById('aName'));
      if(focusEl) focusEl.focus();
    }, 200);
  }
  function render(){
    var q=(document.getElementById('aSearch').value||'').trim().toLowerCase();
    var list=allUsers.filter(function(u){
      if(!q) return true;
      return (u.uid+' '+u.name+' '+u.email+' '+u.platform+' '+u.status).toLowerCase().indexOf(q)!==-1;
    });
    var el=document.getElementById('uList');
    if(!list.length){ el.innerHTML='<div style="text-align:center;color:#71717a;font-size:0.78rem;padding:1.2rem 0;">No users yet.</div>'; return; }
    el.innerHTML=list.map(function(u){
      var liveTag=u.live?'<span style="color:#4ade80;font-size:0.66rem;font-weight:800;"><span class="dot"></span>LIVE</span>':'<span style="color:#71717a;font-size:0.66rem;font-weight:700;">OFFLINE</span>';
      var stTag=u.status==='suspended'?'<span class="bdg" style="background:rgba(245,158,11,0.18);color:#fde68a;">SUSPENDED</span>':(u.status==='banned'?'<span class="bdg" style="background:rgba(239,68,68,0.22);color:#fca5a5;">BANNED</span>':'');
      var acts=u.status==='active'
        ?'<button type="button" class="abtn w" data-act="suspend" data-uid="'+esc(u.uid)+'">Suspend 24h</button><button type="button" class="abtn d" data-act="ban" data-uid="'+esc(u.uid)+'">Ban ID</button>'
        :'<button type="button" class="abtn g" data-act="restore" data-uid="'+esc(u.uid)+'">Restore / Unban</button>';
      return '<div class="urow '+esc(u.status)+'"><div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:5px;"><div style="display:flex;gap:5px;align-items:center;flex-wrap:wrap;"><span class="uid">'+esc(u.uid)+'</span><span class="bdg" style="background:rgba(56,189,248,0.14);color:#7dd3fc;">'+esc(u.platform)+'</span>'+stTag+'</div>'+liveTag+'</div><div style="font-size:0.88rem;font-weight:800;">'+esc(u.name)+'</div><div style="font-size:0.73rem;color:#a1a1aa;margin-top:2px;">'+esc(u.email)+'</div><div class="acts">'+acts+'</div></div>';
    }).join('');
  }
  function loadUsers(){
    fetch(BASE + '/users', { credentials:'include' }).then(function(r){ return r.json().then(function(j){ return {ok:r.ok,d:j}; }); }).then(function(res){
      var g=document.getElementById('gateBox'), d=document.getElementById('dashBox');
      if(!res.ok){
        g.style.display='block'; d.style.display='none'; d.classList.remove('on');
        document.getElementById('btnRefresh').style.display='none';
        document.getElementById('btnAdmLogout').style.display='none';
        return;
      }
      g.style.display='none';
      d.style.display='block';
      d.classList.add('on');
      document.getElementById('btnRefresh').style.display='inline-block';
      document.getElementById('btnAdmLogout').style.display='inline-block';
      document.getElementById('kLive').textContent=String(res.d.live_total||0);
      document.getElementById('kSplit').textContent=(res.d.live_web||0)+' Web • '+(res.d.live_apk||0)+' APK';
      document.getElementById('kTotal').textContent=String(res.d.total_users||0);
      allUsers=res.d.users||[];
      render();
    });
  }
  var bSend=document.getElementById('bSend'), bOtp=document.getElementById('bOtp'), bName=document.getElementById('bName');
  function sendAdmOtp(){
    setErr(''); aEmailVal=(document.getElementById('aEmail').value||'').trim().toLowerCase();
    if(!aEmailVal || aEmailVal.indexOf('@')===-1){ setErr('Enter a valid admin email.'); return; }
    btnBusy(bSend, true, 'Sending OTP...');
    fetch(BASE+'/send_otp',{method:'POST',credentials:'include',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:aEmailVal})})
      .then(function(r){return r.json().then(function(j){return {ok:r.ok,d:j};});})
      .then(function(res){
        if(!res.ok){ btnBusy(bSend, false, 'Send Admin OTP'); setErr(res.d.error||'Denied'); return; }
        btnOk(bSend, 'OTP Sent');
        document.getElementById('aSentNote').textContent='6-digit code sent to '+aEmailVal+'.';
        document.getElementById('aOtp').value='';
        setTimeout(function(){ btnBusy(bSend, false, 'Send Admin OTP'); goStep(2, 'fwd'); }, 280);
      })
      .catch(function(){ btnBusy(bSend, false, 'Send Admin OTP'); setErr('Network error.'); });
  }
  function verifyAdmOtp(){
    setErr('');
    var code=(document.getElementById('aOtp').value||'').replace(/\D/g,'').trim();
    if(code.length!==6){ setErr('Enter the 6-digit OTP.'); return; }
    btnBusy(bOtp, true, 'Verifying OTP...');
    fetch(BASE+'/verify_otp',{method:'POST',credentials:'include',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:aEmailVal,code:code})})
      .then(function(r){return r.json().then(function(j){return {ok:r.ok,d:j};});})
      .then(function(res){
        if(!res.ok){ btnBusy(bOtp, false, 'Verify OTP &rarr;'); setErr(res.d.error||'Invalid OTP'); return; }
        btnOk(bOtp, 'OTP Verified');
        document.getElementById('aName').value='';
        setTimeout(function(){ btnBusy(bOtp, false, 'Verify OTP &rarr;'); goStep(3, 'fwd'); }, 280);
      })
      .catch(function(){ btnBusy(bOtp, false, 'Verify OTP &rarr;'); setErr('Network error.'); });
  }
  function verifyAdmName(){
    setErr('');
    var nm=(document.getElementById('aName').value||'').trim();
    if(!nm){ setErr('Enter verification name.'); return; }
    btnBusy(bName, true, 'Unlocking...');
    fetch(BASE+'/verify_name',{method:'POST',credentials:'include',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:nm})})
      .then(function(r){return r.json().then(function(j){return {ok:r.ok,d:j};});})
      .then(function(res){
        if(!res.ok){ btnBusy(bName, false, 'Unlock Admin Board'); setErr(res.d.error||'Verification failed'); return; }
        btnOk(bName, 'Unlocked');
        setTimeout(function(){ btnBusy(bName, false, 'Unlock Admin Board'); loadUsers(); }, 320);
      })
      .catch(function(){ btnBusy(bName, false, 'Unlock Admin Board'); setErr('Network error.'); });
  }
  bSend.addEventListener('click', sendAdmOtp);
  bOtp.addEventListener('click', verifyAdmOtp);
  bName.addEventListener('click', verifyAdmName);
  document.getElementById('bBack1').addEventListener('click', function(){ goStep(1, 'back'); });
  document.getElementById('aEmail').addEventListener('keydown', function(e){ if(e.key==='Enter'){ e.preventDefault(); sendAdmOtp(); } });
  document.getElementById('aOtp').addEventListener('input', function(){ this.value=this.value.replace(/\D/g,'').slice(0,6); });
  document.getElementById('aOtp').addEventListener('keydown', function(e){ if(e.key==='Enter'){ e.preventDefault(); verifyAdmOtp(); } });
  document.getElementById('aName').addEventListener('keydown', function(e){ if(e.key==='Enter'){ e.preventDefault(); verifyAdmName(); } });
  document.getElementById('aSearch').addEventListener('input',render);
  document.getElementById('btnRefresh').addEventListener('click',loadUsers);
  document.getElementById('btnAdmLogout').addEventListener('click',function(){
    fetch(BASE+'/logout',{method:'POST',credentials:'include'}).finally(function(){
      document.getElementById('dashBox').style.display='none';
      document.getElementById('dashBox').classList.remove('on');
      document.getElementById('btnRefresh').style.display='none';
      document.getElementById('btnAdmLogout').style.display='none';
      document.getElementById('gateBox').style.display='block';
      document.getElementById('aOtp').value='';
      document.getElementById('aName').value='';
      goStep(1, 'back');
    });
  });
  document.getElementById('uList').addEventListener('click',function(e){
    var b=e.target.closest('[data-act]'); if(!b) return;
    fetch(BASE+'/moderate',{method:'POST',credentials:'include',headers:{'Content-Type':'application/json'},body:JSON.stringify({uid:b.dataset.uid,action:b.dataset.act,hours:24})})
      .then(function(){ loadUsers(); });
  });
  loadUsers();
  setInterval(function(){ if(document.getElementById('dashBox').style.display==='block') loadUsers(); }, 25000);
})();
</script>
</body>
</html>"""

    @app.route('/' + _PSH_ADMIN_SLUG, methods=['GET'])
    def psh_owner_admin_page():
        if _psh_is_apk_request():
            return jsonify({'error': 'Not available in app'}), 403
        html_out = _ADMIN_PAGE_HTML.replace('__ADMIN_SLUG_JSON__', json.dumps(_PSH_ADMIN_SLUG))
        return make_response(html_out, 200, {'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store'})

    @app.route('/api/_adm/' + _PSH_ADMIN_SLUG + '/send_otp', methods=['POST'])
    def psh_adm_send_otp():
        if _psh_is_apk_request():
            return jsonify({'error': 'Forbidden'}), 403
        _ensure_psh_auth_tables()
        owner_email = os.environ.get('ADMIN_EMAIL', '').strip().lower()
        data = request.get_json(silent=True) or {}
        em = str(data.get('email') or '').strip().lower()
        if not owner_email or not _psh_hmac.compare_digest(em, owner_email):
            return jsonify({'error': 'Unauthorized email.'}), 403
        conn = _psh_auth_db_connect()
        try:
            code, err = _psh_issue_otp(conn, owner_email, 'admin')
            if err:
                return jsonify({'error': err}), 429
            ok, send_err = _psh_send_brevo_otp(owner_email, code, is_admin=True)
            if not ok:
                return jsonify({'error': send_err}), 502
            return jsonify({'ok': True}), 200
        finally:
            conn.close()

    @app.route('/api/_adm/' + _PSH_ADMIN_SLUG + '/verify_otp', methods=['POST'])
    def psh_adm_verify_otp():
        if _psh_is_apk_request():
            return jsonify({'error': 'Forbidden'}), 403
        _ensure_psh_auth_tables()
        owner_email = os.environ.get('ADMIN_EMAIL', '').strip().lower()
        data = request.get_json(silent=True) or {}
        em = str(data.get('email') or '').strip().lower()
        code = str(data.get('code') or '').strip()
        if not owner_email or not _psh_hmac.compare_digest(em, owner_email):
            return jsonify({'error': 'Unauthorized.'}), 403
        conn = _psh_auth_db_connect()
        try:
            ok, err = _psh_verify_otp_code(conn, owner_email, 'admin', code)
            if not ok:
                return jsonify({'error': err}), 400
            step_tok = _psh_secrets.token_urlsafe(24)
            now = time.time()
            _psh_auth_exec(
                conn,
                'INSERT INTO psh_auth_sessions (token_hash, uid, is_admin, created_at, expires_at) VALUES (%s, %s, 2, %s, %s)',
                (_psh_sha256(step_tok), 'ADMIN_STEP', now, now + 300)
            )
            conn.commit()
            resp = make_response(jsonify({'ok': True}), 200)
            resp.set_cookie(
                'psh_adm_step', step_tok, max_age=300, httponly=True,
                secure=app.config['SESSION_COOKIE_SECURE'], samesite='Strict'
            )
            return resp
        finally:
            conn.close()

    @app.route('/api/_adm/' + _PSH_ADMIN_SLUG + '/verify_name', methods=['POST'])
    def psh_adm_verify_name():
        if _psh_is_apk_request():
            return jsonify({'error': 'Forbidden'}), 403
        _ensure_psh_auth_tables()
        verify_name = os.environ.get('ADMIN_VERIFY_NAME', '').strip()
        step_tok = (request.cookies.get('psh_adm_step') or '').strip()
        data = request.get_json(silent=True) or {}
        nm = str(data.get('name') or '').strip()
        if not verify_name or not step_tok:
            return jsonify({'error': 'OTP verification required first.'}), 403
        conn = _psh_auth_db_connect()
        try:
            now = time.time()
            row = _psh_auth_exec(
                conn,
                'SELECT 1 FROM psh_auth_sessions WHERE token_hash = %s AND is_admin = 2 AND expires_at > %s',
                (_psh_sha256(step_tok), now)
            ).fetchone()
            if not row:
                return jsonify({'error': 'OTP step expired. Start again.'}), 403
            if not _psh_hmac.compare_digest(nm, verify_name):
                return jsonify({'error': 'Verification name did not match.'}), 403
            _psh_auth_exec(conn, 'DELETE FROM psh_auth_sessions WHERE token_hash = %s', (_psh_sha256(step_tok),))
            admin_tok = _psh_secrets.token_urlsafe(32)
            _psh_auth_exec(
                conn,
                'INSERT INTO psh_auth_sessions (token_hash, uid, is_admin, created_at, expires_at) VALUES (%s, %s, 1, %s, %s)',
                (_psh_sha256(admin_tok), 'OWNER_ADMIN', now, now + 60 * 60 * 24 * 365)
            )
            conn.commit()
            resp = make_response(jsonify({'ok': True}), 200)
            resp.delete_cookie('psh_adm_step')
            resp.set_cookie(
                'psh_admin_sess', admin_tok,
                max_age=60 * 60 * 24 * 365, httponly=True,
                secure=app.config['SESSION_COOKIE_SECURE'], samesite='Strict'
            )
            return resp
        finally:
            conn.close()

    @app.route('/api/_adm/' + _PSH_ADMIN_SLUG + '/users', methods=['GET'])
    def psh_adm_users():
        if _psh_is_apk_request():
            return jsonify({'error': 'Forbidden'}), 403
        _ensure_psh_auth_tables()
        conn = _psh_auth_db_connect()
        try:
            if not _psh_verify_admin_cookie(conn):
                return jsonify({'error': 'Unauthorized'}), 401
            now = time.time()
            rows = _psh_auth_exec(
                conn,
                'SELECT uid, email, name, platform, status, suspended_until, created_at, last_seen '
                'FROM psh_otp_users ORDER BY last_seen DESC'
            ).fetchall()
            users_out = []
            live_web = 0
            live_apk = 0
            for r in rows:
                uid, email, name, plat, st, su, cat, lseen = r
                st, su = _psh_effective_status(conn, uid, st, su)
                is_live = (st == 'active') and ((now - float(lseen or 0)) <= 120)
                if is_live:
                    if plat == 'APK':
                        live_apk += 1
                    else:
                        live_web += 1
                users_out.append({
                    'uid': uid, 'email': email, 'name': name, 'platform': plat,
                    'status': st, 'suspended_until': su, 'live': is_live,
                    'created_at': cat, 'last_seen': lseen
                })
            return jsonify({
                'live_total': live_web + live_apk,
                'live_web': live_web,
                'live_apk': live_apk,
                'total_users': len(users_out),
                'users': users_out
            }), 200
        finally:
            conn.close()

    @app.route('/api/_adm/' + _PSH_ADMIN_SLUG + '/moderate', methods=['POST'])
    def psh_adm_moderate():
        if _psh_is_apk_request():
            return jsonify({'error': 'Forbidden'}), 403
        _ensure_psh_auth_tables()
        conn = _psh_auth_db_connect()
        try:
            if not _psh_verify_admin_cookie(conn):
                return jsonify({'error': 'Unauthorized'}), 401
            data = request.get_json(silent=True) or {}
            uid = str(data.get('uid') or '').strip()
            act = str(data.get('action') or '').strip().lower()
            hours = max(1, min(720, int(data.get('hours') or 24)))
            if not uid or act not in ('suspend', 'ban', 'restore'):
                return jsonify({'error': 'Invalid moderation request'}), 400
            if act == 'suspend':
                until = time.time() + hours * 3600
                _psh_auth_exec(conn, "UPDATE psh_otp_users SET status = 'suspended', suspended_until = %s WHERE uid = %s", (until, uid))
                _psh_auth_exec(conn, 'DELETE FROM psh_auth_sessions WHERE uid = %s AND is_admin = 0', (uid,))
            elif act == 'ban':
                _psh_auth_exec(conn, "UPDATE psh_otp_users SET status = 'banned', suspended_until = 0 WHERE uid = %s", (uid,))
                _psh_auth_exec(conn, 'DELETE FROM psh_auth_sessions WHERE uid = %s AND is_admin = 0', (uid,))
            else:
                _psh_auth_exec(conn, "UPDATE psh_otp_users SET status = 'active', suspended_until = 0 WHERE uid = %s", (uid,))
            conn.commit()
            return jsonify({'ok': True}), 200
        finally:
            conn.close()

    @app.route('/api/_adm/' + _PSH_ADMIN_SLUG + '/logout', methods=['POST'])
    def psh_adm_logout():
        if _psh_is_apk_request():
            return jsonify({'error': 'Forbidden'}), 403
        _ensure_psh_auth_tables()
        adm_tok = (request.cookies.get('psh_admin_sess') or '').strip()
        step_tok = (request.cookies.get('psh_adm_step') or '').strip()
        if adm_tok or step_tok:
            conn = _psh_auth_db_connect()
            try:
                if adm_tok:
                    _psh_auth_exec(conn, 'DELETE FROM psh_auth_sessions WHERE token_hash = %s AND is_admin = 1', (_psh_sha256(adm_tok),))
                if step_tok:
                    _psh_auth_exec(conn, 'DELETE FROM psh_auth_sessions WHERE token_hash = %s AND is_admin = 2', (_psh_sha256(step_tok),))
                conn.commit()
            finally:
                conn.close()
        resp = make_response(jsonify({'ok': True}), 200)
        resp.set_cookie('psh_admin_sess', '', max_age=0, expires=0, httponly=True, secure=app.config['SESSION_COOKIE_SECURE'], samesite='Strict')
        resp.set_cookie('psh_adm_step', '', max_age=0, expires=0, httponly=True, secure=app.config['SESSION_COOKIE_SECURE'], samesite='Strict')
        return resp


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)