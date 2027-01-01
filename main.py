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
    resp = make_response(HTML_TEMPLATE, 200)
    resp.headers['Content-Type'] = 'text/html; charset=utf-8'
    resp.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    resp.headers['Pragma'] = 'no-cache'
    return resp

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


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)