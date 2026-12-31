import os
import json
import base64
import logging
from io import BytesIO
from PIL import Image, ImageOps
from flask import Flask, request, jsonify
from google import genai

app = Flask(__name__)
app.logger.setLevel(logging.INFO)
AI_MODEL = os.environ.get('GEMINI_MODEL', 'gemini-3.5-flash-lite')

# Keep one live Gemini client per worker.
_gemini_client = None
_gemini_client_key = None

def get_client():
    global _gemini_client, _gemini_client_key
    key = os.environ.get("GEMINI_API_KEY")
    if not key:
        raise ValueError("GEMINI_API_KEY is missing in Render Environment Variables.")
    if _gemini_client is None or _gemini_client_key != key:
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

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
    <meta name="theme-color" content="#050507">
    <link rel="manifest" href="/manifest.json">
    <title>PSH Diet | AI Nutrition &amp; Fitness Tracker</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=Outfit:wght@600;700;800;900&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg: #050507;
            --bg-elev: #0c0c10;
            --card: rgba(18, 18, 24, 0.72);
            --card-solid: #111116;
            --card-hover: rgba(28, 28, 36, 0.85);
            --border: rgba(255, 255, 255, 0.08);
            --border-light: rgba(255, 255, 255, 0.14);
            --red: #ff2e43;
            --red-2: #dc2626;
            --red-deep: #7f1d1d;
            --red-soft: rgba(255, 46, 67, 0.13);
            --red-glow: rgba(255, 46, 67, 0.42);
            --amber: #f59e0b;
            --ice: #e4e4e7;
            --text: #fafafa;
            --muted: #8e8e98;
            --glass: blur(22px) saturate(150%);
        }
        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
            -webkit-tap-highlight-color: transparent;
        }
        h1, h2, h3, .display-num, .brand-font {
            font-family: 'Outfit', 'Inter', sans-serif;
        }
        html, body {
            background: var(--bg);
            color: var(--text);
            line-height: 1.4;
            min-height: 100vh;
            overflow-x: hidden;
            -webkit-font-smoothing: antialiased;
        }
        body {
            padding-bottom: 112px;
            background-image:
                radial-gradient(ellipse 90% 42% at 50% -12%, rgba(255, 46, 67, 0.22), transparent 68%),
                radial-gradient(circle at 88% 28%, rgba(220, 38, 38, 0.09), transparent 45%),
                radial-gradient(circle at 12% 72%, rgba(255, 46, 67, 0.07), transparent 45%);
        }
        button, a, [data-action] {
            touch-action: manipulation;
        }

        #camInput {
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
            top: -80px;
            left: 50%;
            transform: translateX(-50%);
            z-index: 3000;
            background: rgba(16, 16, 22, 0.94);
            backdrop-filter: var(--glass);
            color: #fff;
            border: 1px solid rgba(255, 255, 255, 0.14);
            border-left: 3px solid var(--red);
            padding: 0.72rem 1.3rem;
            border-radius: 999px;
            font-size: 0.82rem;
            font-weight: 700;
            box-shadow: 0 18px 40px rgba(0, 0, 0, 0.75), 0 0 24px rgba(255, 46, 67, 0.22);
            transition: top 0.35s cubic-bezier(0.22, 1, 0.36, 1);
            white-space: nowrap;
        }
        #toast.visible { top: 18px; }
        #slowNetBar {
            display: none;
            background: rgba(255, 46, 67, 0.16);
            border-bottom: 1px solid rgba(255, 46, 67, 0.35);
            color: #fda4af;
            text-align: center;
            font-size: 0.74rem;
            font-weight: 700;
            padding: 0.45rem 1rem;
        }

        /* ==================== ONBOARDING / SETUP SCREEN ==================== */
        #setupScreen {
            display: none;
            position: fixed;
            inset: 0;
            z-index: 500;
            background: #050507;
            background-image:
                radial-gradient(ellipse 100% 45% at 50% -10%, rgba(255, 46, 67, 0.28), transparent 65%),
                radial-gradient(circle at 85% 85%, rgba(185, 28, 28, 0.14), transparent 50%);
            overflow-y: auto;
            padding: 1.25rem 1rem 3rem;
        }
        .setup-wrap {
            max-width: 440px;
            margin: 0 auto;
        }
        .setup-hero {
            text-align: left;
            padding: 0.8rem 0.2rem 1.25rem;
        }
        .setup-pill {
            display: inline-flex;
            align-items: center;
            gap: 0.5rem;
            background: rgba(255, 46, 67, 0.12);
            border: 1px solid rgba(255, 46, 67, 0.35);
            padding: 0.3rem 0.75rem 0.3rem 0.35rem;
            border-radius: 999px;
            margin-bottom: 0.9rem;
        }
        .setup-pill-tag {
            background: linear-gradient(135deg, var(--red), var(--red-2));
            color: #fff;
            font-size: 0.66rem;
            font-weight: 900;
            padding: 0.18rem 0.5rem;
            border-radius: 999px;
            letter-spacing: 0.08em;
        }
        .setup-pill-txt {
            font-size: 0.7rem;
            font-weight: 800;
            color: #fda4af;
            letter-spacing: 0.08em;
            text-transform: uppercase;
        }
        .setup-hero h1 {
            font-size: 2rem;
            font-weight: 900;
            line-height: 1.1;
            letter-spacing: -0.03em;
            background: linear-gradient(180deg, #ffffff 30%, #a1a1aa 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin-bottom: 0.45rem;
        }
        .setup-hero p {
            font-size: 0.84rem;
            color: var(--muted);
            line-height: 1.5;
        }
        .setup-card {
            background: rgba(16, 16, 22, 0.82);
            backdrop-filter: var(--glass);
            -webkit-backdrop-filter: var(--glass);
            border: 1px solid rgba(255, 255, 255, 0.09);
            border-radius: 26px;
            padding: 1.35rem 1.2rem;
            box-shadow: 0 24px 60px rgba(0, 0, 0, 0.65), inset 0 1px 0 rgba(255, 255, 255, 0.06);
        }
        .field-lbl {
            display: block;
            font-size: 0.7rem;
            color: var(--muted);
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.07em;
            margin-bottom: 0.4rem;
        }
        .input-shell {
            position: relative;
            margin-bottom: 0.95rem;
        }
        .field-inp {
            width: 100%;
            background: rgba(5, 5, 8, 0.75);
            border: 1px solid var(--border);
            color: #fff;
            padding: 0.88rem 1rem;
            border-radius: 15px;
            font-size: 0.96rem;
            font-weight: 600;
            outline: none;
            transition: border-color 0.2s ease, box-shadow 0.2s ease;
        }
        .field-inp.has-unit { padding-right: 2.8rem; }
        .field-inp:focus {
            border-color: var(--red);
            box-shadow: 0 0 0 3px rgba(255, 46, 67, 0.16);
        }
        .inp-unit {
            position: absolute;
            right: 0.9rem;
            top: 50%;
            transform: translateY(-50%);
            font-size: 0.74rem;
            font-weight: 700;
            color: var(--muted);
            pointer-events: none;
        }
        .mode-grid {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 0.6rem;
            margin-bottom: 1.15rem;
        }
        .mode-opt {
            position: relative;
            background: rgba(255, 255, 255, 0.025);
            border: 1px solid var(--border);
            border-radius: 18px;
            padding: 0.95rem 0.4rem;
            text-align: center;
            cursor: pointer;
            transition: all 0.22s cubic-bezier(0.22, 1, 0.36, 1);
        }
        .mode-opt .mode-ico {
            width: 38px;
            height: 38px;
            margin: 0 auto 0.45rem;
            border-radius: 12px;
            background: rgba(255, 255, 255, 0.05);
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 1.2rem;
            transition: all 0.22s ease;
        }
        .mode-opt.active {
            background: linear-gradient(180deg, rgba(255, 46, 67, 0.18), rgba(255, 46, 67, 0.04));
            border-color: var(--red);
            box-shadow: 0 8px 24px rgba(255, 46, 67, 0.22);
            transform: translateY(-2px);
        }
        .mode-opt.active .mode-ico {
            background: linear-gradient(135deg, var(--red), var(--red-2));
            box-shadow: 0 4px 14px rgba(255, 46, 67, 0.45);
        }
        .bmi-card {
            display: none;
            background: rgba(5, 5, 8, 0.7);
            border: 1px solid rgba(255, 46, 67, 0.28);
            border-radius: 18px;
            padding: 0.95rem 1rem;
            margin-bottom: 1.05rem;
        }
        .bmi-spectrum {
            position: relative;
            height: 7px;
            border-radius: 999px;
            background: linear-gradient(90deg, #38bdf8 0%, #22c55e 38%, #f59e0b 68%, #ff2e43 100%);
            margin: 0.65rem 0 0.4rem;
        }
        .bmi-pin {
            position: absolute;
            top: 50%;
            left: 40%;
            width: 15px;
            height: 15px;
            border-radius: 50%;
            background: #fff;
            border: 3px solid #050507;
            transform: translate(-50%, -50%);
            box-shadow: 0 0 10px rgba(255, 255, 255, 0.8);
            transition: left 0.35s ease;
        }
        .live-plan-preview {
            display: none;
            grid-template-columns: 1fr 1fr;
            gap: 0.55rem;
            margin-bottom: 1rem;
        }
        .lp-tile {
            background: rgba(255, 46, 67, 0.08);
            border: 1px solid rgba(255, 46, 67, 0.25);
            border-radius: 14px;
            padding: 0.65rem 0.75rem;
            text-align: center;
        }
        .btn-primary {
            width: 100%;
            padding: 0.98rem 1.2rem;
            border-radius: 16px;
            border: none;
            background: linear-gradient(135deg, #ff2e43 0%, #c81e1e 100%);
            color: #fff;
            font-family: 'Outfit', sans-serif;
            font-size: 1rem;
            font-weight: 800;
            letter-spacing: 0.01em;
            cursor: pointer;
            box-shadow: 0 10px 28px rgba(255, 46, 67, 0.38), inset 0 1px 0 rgba(255, 255, 255, 0.25);
            transition: transform 0.15s ease, box-shadow 0.2s ease;
        }
        .btn-primary:active { transform: scale(0.97); }

        /* ==================== HEADER ==================== */
        .app-header {
            position: sticky;
            top: 0;
            z-index: 50;
            background: rgba(5, 5, 7, 0.72);
            backdrop-filter: var(--glass);
            -webkit-backdrop-filter: var(--glass);
            border-bottom: 1px solid var(--border);
        }
        .header-inner {
            max-width: 520px;
            margin: 0 auto;
            padding: 0.8rem 1rem;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }
        .brand-lockup {
            display: flex;
            align-items: center;
            gap: 0.55rem;
        }
        .brand-mark {
            width: 32px;
            height: 32px;
            border-radius: 10px;
            background: linear-gradient(135deg, var(--red), #991b1b);
            display: flex;
            align-items: center;
            justify-content: center;
            font-family: 'Outfit', sans-serif;
            font-weight: 900;
            font-size: 0.85rem;
            color: #fff;
            box-shadow: 0 4px 16px var(--red-glow);
        }
        .brand-name {
            font-family: 'Outfit', sans-serif;
            font-weight: 900;
            font-size: 1.05rem;
            letter-spacing: -0.02em;
        }
        .brand-name span { color: var(--red); }
        .header-badges {
            display: flex;
            align-items: center;
            gap: 0.45rem;
        }
        .pill-badge {
            background: rgba(255, 255, 255, 0.05);
            border: 1px solid var(--border);
            padding: 0.42rem 0.78rem;
            border-radius: 999px;
            font-size: 0.74rem;
            font-weight: 800;
            letter-spacing: 0.03em;
            display: inline-flex;
            align-items: center;
            gap: 0.3rem;
            cursor: pointer;
            transition: transform 0.15s ease;
        }
        .pill-badge:active { transform: scale(0.94); }
        .btn-coach-mini {
            background: linear-gradient(135deg, rgba(255, 46, 67, 0.2), rgba(20, 20, 28, 0.9));
            border: 1px solid rgba(255, 46, 67, 0.5);
            color: #fff;
            padding: 0.44rem 0.85rem;
            border-radius: 999px;
            font-size: 0.76rem;
            font-weight: 800;
            display: inline-flex;
            align-items: center;
            gap: 0.35rem;
            cursor: pointer;
            box-shadow: 0 4px 16px rgba(255, 46, 67, 0.22);
        }

        /* ==================== WEEK STRIP ==================== */
        .week-bar {
            max-width: 520px;
            margin: 0 auto;
            padding: 0.85rem 1rem 0.35rem;
            display: grid;
            grid-template-columns: repeat(7, 1fr);
            gap: 0.34rem;
        }
        .day-item {
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 0.32rem;
            padding: 0.52rem 0.15rem;
            border-radius: 18px;
            border: 1px solid transparent;
            cursor: pointer;
            transition: all 0.2s ease;
        }
        .day-item .d-name { font-size: 0.64rem; color: var(--muted); font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; }
        .day-item .d-num {
            width: 32px;
            height: 32px;
            border-radius: 11px;
            background: rgba(255, 255, 255, 0.035);
            border: 1px solid var(--border);
            display: flex;
            align-items: center;
            justify-content: center;
            font-family: 'Outfit', sans-serif;
            font-size: 0.86rem;
            font-weight: 700;
        }
        .day-dot { width: 4px; height: 4px; border-radius: 50%; background: transparent; }
        .day-item.has-log .day-dot { background: var(--red); }
        .day-item.active {
            background: linear-gradient(180deg, rgba(255, 46, 67, 0.18), rgba(255, 46, 67, 0.03));
            border-color: rgba(255, 46, 67, 0.45);
        }
        .day-item.active .d-name { color: #fff; }
        .day-item.active .d-num {
            background: linear-gradient(135deg, var(--red), var(--red-2));
            border-color: var(--red);
            color: #fff;
            box-shadow: 0 4px 16px var(--red-glow);
        }

        /* ==================== MAIN CONTENT ==================== */
        .main-wrap {
            max-width: 520px;
            margin: 0 auto;
            padding: 0.25rem 1rem;
        }
        .sec-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin: 1.3rem 0 0.65rem;
        }
        .sec-header h2 {
            font-size: 1.12rem;
            font-weight: 800;
            letter-spacing: -0.02em;
        }
        .sec-link {
            font-size: 0.76rem;
            color: var(--muted);
            font-weight: 700;
            cursor: pointer;
        }
        .panel {
            background: var(--card);
            backdrop-filter: var(--glass);
            -webkit-backdrop-filter: var(--glass);
            border: 1px solid var(--border);
            border-radius: 24px;
            padding: 1.25rem;
            margin-bottom: 0.9rem;
            box-shadow: 0 14px 36px rgba(0, 0, 0, 0.42), inset 0 1px 0 rgba(255, 255, 255, 0.06);
        }

        /* HERO CALORIE BENTO */
        .hero-card {
            background: linear-gradient(160deg, rgba(32, 16, 20, 0.88) 0%, rgba(12, 12, 17, 0.95) 65%);
            border: 1px solid rgba(255, 46, 67, 0.26);
            position: relative;
            overflow: hidden;
        }
        .hero-card::before {
            content: "";
            position: absolute;
            top: -50px;
            left: 50%;
            transform: translateX(-50%);
            width: 240px;
            height: 110px;
            background: radial-gradient(circle, rgba(255, 46, 67, 0.22), transparent 70%);
            pointer-events: none;
        }
        .hero-top {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 0.6rem;
        }
        .pct-badge {
            font-size: 0.7rem;
            font-weight: 800;
            color: #fda4af;
            background: rgba(255, 46, 67, 0.14);
            border: 1px solid rgba(255, 46, 67, 0.3);
            padding: 0.24rem 0.65rem;
            border-radius: 999px;
        }
        .budget-grid {
            display: grid;
            grid-template-columns: 74px 1fr 74px;
            align-items: center;
            text-align: center;
        }
        .b-stat-label { font-size: 0.68rem; color: var(--muted); font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; }
        .b-stat-num { font-family: 'Outfit', sans-serif; font-size: 1.45rem; font-weight: 800; margin: 0.15rem 0; }
        .b-stat-unit { font-size: 0.66rem; color: var(--muted); font-weight: 600; }
        .arc-box { position: relative; width: 196px; height: 114px; margin: 0 auto; }
        .arc-center-text { position: absolute; bottom: 4px; left: 0; right: 0; text-align: center; }
        .arc-glow { filter: drop-shadow(0 0 10px rgba(255, 46, 67, 0.6)); }
        .goal-chip {
            display: inline-flex;
            align-items: center;
            gap: 0.35rem;
            margin: 0.55rem auto 1.1rem;
            padding: 0.42rem 1rem;
            border-radius: 999px;
            background: rgba(255, 255, 255, 0.05);
            border: 1px solid var(--border-light);
            color: #fff;
            font-size: 0.76rem;
            font-weight: 700;
            cursor: pointer;
        }

        /* MACRO MINI-CARDS */
        .macros-grid {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 0.6rem;
            padding-top: 1rem;
            border-top: 1px solid var(--border);
            text-align: left;
        }
        .macro-box {
            background: rgba(255, 255, 255, 0.03);
            border: 1px solid var(--border);
            border-radius: 16px;
            padding: 0.72rem 0.7rem;
        }
        .macro-lbl { font-size: 0.68rem; color: var(--muted); font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; }
        .macro-val { font-family: 'Outfit', sans-serif; font-size: 0.9rem; font-weight: 800; margin: 0.25rem 0 0.45rem; }
        .bar-track { height: 5px; background: rgba(255, 255, 255, 0.09); border-radius: 999px; overflow: hidden; }
        .bar-fill {
            height: 100%;
            border-radius: 999px;
            width: 0%;
            transition: width 0.5s cubic-bezier(0.22, 1, 0.36, 1);
        }
        .bar-prot { background: linear-gradient(90deg, #ff2e43, #fb7185); box-shadow: 0 0 8px rgba(255, 46, 67, 0.45); }
        .bar-carb { background: linear-gradient(90deg, #e4e4e7, #ffffff); }
        .bar-fat { background: linear-gradient(90deg, #f59e0b, #fbbf24); }

        /* QUICK ACTION STRIP */
        .quick-strip {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 0.6rem;
            margin-bottom: 0.9rem;
        }
        .qs-btn {
            background: var(--card);
            border: 1px solid var(--border);
            border-radius: 18px;
            padding: 0.85rem 0.5rem;
            color: #fff;
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 0.4rem;
            cursor: pointer;
            font-size: 0.75rem;
            font-weight: 700;
            transition: transform 0.15s ease, border-color 0.2s ease;
        }
        .qs-btn:active { transform: scale(0.95); border-color: var(--red); }
        .qs-btn.primary-qs {
            background: linear-gradient(145deg, rgba(255, 46, 67, 0.22), rgba(20, 14, 18, 0.9));
            border-color: rgba(255, 46, 67, 0.45);
        }
        .qs-ico {
            width: 34px;
            height: 34px;
            border-radius: 11px;
            background: rgba(255, 255, 255, 0.06);
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 1.05rem;
        }
        .primary-qs .qs-ico { background: linear-gradient(135deg, var(--red), var(--red-2)); }

        /* EMPTY EATEN BANNER */
        .eaten-banner {
            background: linear-gradient(155deg, rgba(185, 28, 28, 0.35) 0%, rgba(16, 16, 22, 0.92) 75%);
            border: 1px solid rgba(255, 46, 67, 0.35);
            border-radius: 24px;
            padding: 1.55rem 1.2rem;
            text-align: center;
            margin-bottom: 0.9rem;
        }
        .eaten-cta-row {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 0.6rem;
            margin-top: 1rem;
        }
        .btn-dark-pill {
            padding: 0.85rem 1rem;
            border-radius: 14px;
            background: rgba(255, 255, 255, 0.07);
            border: 1px solid var(--border-light);
            color: #fff;
            font-size: 0.84rem;
            font-weight: 800;
            cursor: pointer;
        }

        /* MEAL ITEMS */
        .meal-item {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 0.65rem;
            padding: 0.95rem 0;
            border-bottom: 1px solid var(--border);
        }
        .meal-item:last-child { border-bottom: none; }
        .meal-title { font-size: 0.93rem; font-weight: 700; word-break: break-word; }
        .macro-pills {
            display: flex;
            flex-wrap: wrap;
            gap: 0.35rem;
            margin-top: 0.3rem;
        }
        .m-pill {
            font-size: 0.68rem;
            font-weight: 700;
            padding: 0.16rem 0.48rem;
            border-radius: 6px;
            background: rgba(255, 255, 255, 0.06);
            color: var(--muted);
        }
        .m-pill.p { color: #fda4af; background: rgba(255, 46, 67, 0.12); }
        .stepper-box {
            display: inline-flex;
            align-items: center;
            gap: 0.5rem;
            margin-top: 0.5rem;
            padding: 0.22rem 0.45rem;
            border-radius: 999px;
            background: rgba(255, 255, 255, 0.05);
            border: 1px solid var(--border);
        }
        .step-btn {
            width: 28px;
            height: 28px;
            border-radius: 50%;
            border: none;
            background: rgba(255, 255, 255, 0.1);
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
            border-radius: 10px;
            background: var(--red-soft);
            border: 1px solid rgba(255, 46, 67, 0.3);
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
            padding: 0.85rem;
            border-radius: 15px;
            background: var(--red-soft);
            border: 1px solid rgba(255, 46, 67, 0.32);
            color: #fda4af;
            font-size: 0.85rem;
            font-weight: 800;
            cursor: pointer;
            margin-top: 0.85rem;
            transition: transform 0.15s ease;
        }
        .btn-soft-red:active { transform: scale(0.97); }

        /* QUICK WORKOUT CHIPS */
        .wk-chips {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 0.5rem;
            margin-top: 0.85rem;
        }
        .wk-chip {
            background: rgba(255, 255, 255, 0.04);
            border: 1px solid var(--border);
            color: #e4e4e7;
            padding: 0.58rem 0.4rem;
            border-radius: 12px;
            font-size: 0.74rem;
            font-weight: 700;
            cursor: pointer;
        }
        .wk-chip:active { border-color: var(--red); background: var(--red-soft); }

        /* WATER */
        .water-cups {
            display: grid;
            grid-template-columns: repeat(8, 1fr);
            gap: 0.42rem;
            margin: 1rem 0 0.85rem;
        }
        .cup {
            height: 44px;
            border-radius: 6px 6px 12px 12px;
            background: rgba(255, 255, 255, 0.05);
            border: 1px solid rgba(255, 255, 255, 0.12);
            color: var(--red);
            font-weight: 900;
            font-size: 1rem;
            display: flex;
            align-items: center;
            justify-content: center;
            cursor: pointer;
            transition: all 0.2s ease;
        }
        .cup.active {
            background: linear-gradient(180deg, #ff2e43, #991b1b);
            border-color: #fb7185;
            color: #fff;
            box-shadow: 0 4px 14px rgba(255, 46, 67, 0.35);
        }

        /* WEIGHT & CALENDAR */
        .btn-update-wt {
            background: var(--red-soft);
            border: 1px solid rgba(255, 46, 67, 0.38);
            color: #fda4af;
            padding: 0.55rem 0.95rem;
            border-radius: 12px;
            font-size: 0.8rem;
            font-weight: 800;
            cursor: pointer;
            white-space: nowrap;
        }
        .cal-box {
            margin-top: 0.9rem;
            padding: 0.95rem;
            border-radius: 16px;
            background: rgba(5, 5, 8, 0.55);
            border: 1px solid var(--border);
        }
        .cal-grid {
            display: grid;
            grid-template-columns: repeat(7, 1fr);
            gap: 0.26rem;
            margin-top: 0.65rem;
            text-align: center;
        }
        .cal-h { font-size: 0.62rem; color: var(--muted); font-weight: 700; }
        .cal-d {
            font-size: 0.72rem;
            padding: 0.34rem 0;
            border-radius: 8px;
            background: rgba(255, 255, 255, 0.03);
            color: var(--muted);
            font-weight: 600;
        }
        .cal-d.today { border: 1px solid rgba(255, 255, 255, 0.8); color: #fff; font-weight: 800; }
        .cal-d.goal-day {
            background: linear-gradient(135deg, var(--red), var(--red-2));
            color: #fff;
            font-weight: 900;
            box-shadow: 0 2px 10px var(--red-glow);
        }

        /* MOOD */
        .mood-list { display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.65rem; margin: 0.4rem 0 0.85rem; }
        .mood-btn {
            padding: 0.75rem 0.25rem;
            border-radius: 16px;
            background: rgba(255, 255, 255, 0.035);
            border: 1px solid var(--border);
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 0.25rem;
            cursor: pointer;
            transition: all 0.2s ease;
        }
        .mood-btn span:first-child { font-size: 1.45rem; }
        .mood-btn span:last-child { font-size: 0.66rem; color: var(--muted); font-weight: 700; }
        .mood-btn.selected {
            border-color: var(--red);
            background: var(--red-soft);
            transform: translateY(-2px);
            box-shadow: 0 6px 18px rgba(255, 46, 67, 0.26);
        }
        .mood-btn.selected span:last-child { color: #fff; }

        /* FLOATING GLASS BOTTOM DOCK */
        .bottom-bar {
            position: fixed;
            bottom: 12px;
            left: 50%;
            transform: translateX(-50%);
            width: calc(100% - 24px);
            max-width: 496px;
            height: 66px;
            z-index: 60;
            background: rgba(14, 14, 19, 0.88);
            backdrop-filter: blur(24px) saturate(160%);
            -webkit-backdrop-filter: blur(24px) saturate(160%);
            border: 1px solid rgba(255, 255, 255, 0.11);
            border-radius: 26px;
            display: flex;
            align-items: center;
            justify-content: space-around;
            box-shadow: 0 18px 44px rgba(0, 0, 0, 0.72);
        }
        .tab-link {
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 0.22rem;
            color: var(--muted);
            text-decoration: none;
            font-size: 0.66rem;
            font-weight: 700;
            width: 58px;
            transition: color 0.2s ease, transform 0.15s ease;
        }
        .tab-link:active { transform: scale(0.92); }
        .tab-link.active { color: var(--red); }
        .scan-fab {
            width: 62px;
            height: 62px;
            border-radius: 50%;
            background: linear-gradient(135deg, #ff3b52, #b91c1c);
            color: #fff;
            border: 4px solid #050507;
            margin-top: -34px;
            display: flex;
            align-items: center;
            justify-content: center;
            box-shadow: 0 8px 28px rgba(255, 46, 67, 0.6);
            cursor: pointer;
            transition: transform 0.15s ease;
        }
        .scan-fab:active { transform: scale(0.92); }

        /* SHEETS & MODALS */
        .overlay {
            display: none;
            position: fixed;
            inset: 0;
            z-index: 200;
            background: rgba(0, 0, 0, 0.8);
            backdrop-filter: blur(10px);
            -webkit-backdrop-filter: blur(10px);
            align-items: flex-end;
            justify-content: center;
        }
        .sheet {
            width: 100%;
            max-width: 520px;
            max-height: 88vh;
            overflow-y: auto;
            background: rgba(16, 16, 22, 0.97);
            border-top: 1px solid rgba(255, 255, 255, 0.12);
            border-radius: 28px 28px 0 0;
            padding: 1.35rem 1.2rem 2rem;
            box-shadow: 0 -20px 50px rgba(0, 0, 0, 0.75);
            animation: slideUp 0.28s cubic-bezier(0.22, 1, 0.36, 1);
        }
        @keyframes slideUp {
            from { transform: translateY(36px); opacity: 0.6; }
            to { transform: translateY(0); opacity: 1; }
        }
        .search-bar {
            display: flex;
            align-items: center;
            gap: 0.6rem;
            background: rgba(5, 5, 8, 0.75);
            border: 1px solid var(--border);
            border-radius: 999px;
            padding: 0.58rem 0.65rem 0.58rem 1rem;
            margin-bottom: 1rem;
        }
        .search-bar input { width: 100%; background: none; border: none; color: #fff; outline: none; font-size: 0.9rem; }
        .tabs-row {
            display: flex;
            gap: 1.1rem;
            border-bottom: 1px solid var(--border);
            padding-bottom: 0.6rem;
            margin-bottom: 1rem;
            font-size: 0.84rem;
            font-weight: 700;
            overflow-x: auto;
        }
        .tabs-row::-webkit-scrollbar { display: none; }
        .tab-opt { color: var(--muted); cursor: pointer; padding-bottom: 0.3rem; white-space: nowrap; }
        .tab-opt.active { color: #fff; border-bottom: 2px solid var(--red); }
        .quick-actions { display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.55rem; margin-bottom: 1.1rem; }
        .qa-card {
            background: rgba(255, 255, 255, 0.04);
            border: 1px solid var(--border);
            border-radius: 16px;
            padding: 0.85rem 0.3rem;
            text-align: center;
            font-size: 0.72rem;
            font-weight: 700;
            cursor: pointer;
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 0.38rem;
        }
        .preset-card {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 0.6rem;
            background: rgba(255, 255, 255, 0.035);
            border: 1px solid var(--border);
            border-radius: 16px;
            padding: 0.8rem 0.95rem;
            margin-bottom: 0.6rem;
        }
        .add-circle {
            width: 34px;
            height: 34px;
            border-radius: 11px;
            background: rgba(255, 255, 255, 0.08);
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
            gap: 0.8rem;
            padding: 0.9rem 1rem;
            border-radius: 18px;
            background: linear-gradient(135deg, rgba(255, 46, 67, 0.16), rgba(16, 16, 22, 0.9));
            border: 1px solid rgba(255, 46, 67, 0.35);
            margin-bottom: 0.9rem;
        }
        .coach-icon {
            width: 44px;
            height: 44px;
            border-radius: 14px;
            background: linear-gradient(135deg, var(--red), #991b1b);
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 1.3rem;
            font-weight: 900;
            flex-shrink: 0;
            box-shadow: 0 6px 16px var(--red-glow);
        }
        .chat-box {
            max-height: 42vh;
            overflow-y: auto;
            display: flex;
            flex-direction: column;
            gap: 0.75rem;
            padding-bottom: 0.75rem;
            margin-bottom: 0.65rem;
        }
        .msg-ai {
            align-self: flex-start;
            max-width: 92%;
            background: rgba(255, 255, 255, 0.05);
            border: 1px solid var(--border);
            border-left: 3px solid var(--red);
            padding: 0.85rem 1rem;
            border-radius: 6px 18px 18px 18px;
            font-size: 0.86rem;
            line-height: 1.52;
        }
        .msg-user {
            align-self: flex-end;
            max-width: 82%;
            background: linear-gradient(135deg, var(--red), var(--red-2));
            padding: 0.72rem 1rem;
            border-radius: 18px 18px 6px 18px;
            font-size: 0.86rem;
            font-weight: 600;
        }
        .chips-scroll { display: flex; gap: 0.45rem; overflow-x: auto; padding-bottom: 0.6rem; margin-bottom: 0.5rem; }
        .chips-scroll::-webkit-scrollbar { display: none; }
        .chip-btn {
            white-space: nowrap;
            background: rgba(255, 255, 255, 0.06);
            border: 1px solid var(--border);
            color: #e4e4e7;
            font-size: 0.74rem;
            font-weight: 600;
            padding: 0.44rem 0.85rem;
            border-radius: 999px;
            cursor: pointer;
            flex-shrink: 0;
        }
        .loader {
            display: none;
            margin: 1.2rem auto;
            width: 34px;
            height: 34px;
            border: 3px solid rgba(255, 255, 255, 0.12);
            border-top-color: var(--red);
            border-radius: 50%;
            animation: spin 0.75s linear infinite;
        }
        @keyframes spin { to { transform: rotate(360deg); } }
        .page { display: none; }
        .page.active { display: block; animation: fadeIn 0.25s ease; }
        @keyframes fadeIn { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: translateY(0); } }

        .footer-credit { text-align: center; padding: 1.15rem 0 0.6rem; }
        .footer-credit a {
            display: inline-flex;
            align-items: center;
            gap: 0.52rem;
            background: var(--card);
            border: 1px solid var(--border);
            color: #fff;
            text-decoration: none;
            padding: 0.5rem 1.05rem;
            border-radius: 999px;
            font-size: 0.78rem;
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
    </style>
</head>
<body>

    <div id="toast">Saved!</div>
    <input type="file" id="camInput" accept="image/*" capture="environment">

    <!-- ==================== REDESIGNED ONBOARDING SCREEN ==================== -->
    <div id="setupScreen">
        <div class="setup-wrap">
            <div class="setup-hero">
                <div class="setup-pill">
                    <span class="setup-pill-tag">PSH</span>
                    <span class="setup-pill-txt">AI Nutrition Blueprint</span>
                </div>
                <h1>Forge Your<br>Physique.</h1>
                <p>Set your stats and target date. We calculate your exact daily calories, protein, and countdown calendar.</p>
            </div>

            <div class="setup-card">
                <label class="field-lbl">Athlete Name</label>
                <div class="input-shell">
                    <input type="text" id="inpName" class="field-inp" placeholder="e.g. Om Prakash">
                </div>

                <label class="field-lbl">Training Phase</label>
                <div class="mode-grid">
                    <div class="mode-opt active" data-mode="bulk">
                        <div class="mode-ico">💪</div>
                        <div style="font-size:0.84rem; font-weight:800;">Bulk</div>
                        <div style="font-size:0.65rem; color:var(--muted); margin-top:0.1rem;">Build Mass</div>
                    </div>
                    <div class="mode-opt" data-mode="cut">
                        <div class="mode-ico">🔥</div>
                        <div style="font-size:0.84rem; font-weight:800;">Cut</div>
                        <div style="font-size:0.65rem; color:var(--muted); margin-top:0.1rem;">Shred Fat</div>
                    </div>
                    <div class="mode-opt" data-mode="maintain">
                        <div class="mode-ico">⚖️</div>
                        <div style="font-size:0.84rem; font-weight:800;">Recomp</div>
                        <div style="font-size:0.65rem; color:var(--muted); margin-top:0.1rem;">Maintain</div>
                    </div>
                </div>

                <div style="display:grid; grid-template-columns:1fr 1fr; gap:0.65rem;">
                    <div>
                        <label class="field-lbl">Height</label>
                        <div class="input-shell">
                            <input type="number" id="inpHeight" class="field-inp has-unit" placeholder="175">
                            <span class="inp-unit">cm</span>
                        </div>
                    </div>
                    <div>
                        <label class="field-lbl">Current Weight</label>
                        <div class="input-shell">
                            <input type="number" id="inpWeight" class="field-inp has-unit" placeholder="70">
                            <span class="inp-unit">kg</span>
                        </div>
                    </div>
                </div>

                <div id="bmiBox" class="bmi-card">
                    <div style="display:flex; justify-content:space-between; align-items:baseline;">
                        <span style="font-size:0.7rem; color:var(--muted); font-weight:700; letter-spacing:0.06em;">LIVE BMI INDEX</span>
                        <span style="font-size:0.78rem; font-weight:800; color:#fda4af;" id="bmiPreviewStatus">Healthy Weight</span>
                    </div>
                    <div class="display-num" style="font-size:1.8rem; font-weight:900; color:#fff; margin-top:0.1rem;" id="bmiPreviewVal">0.0</div>
                    <div class="bmi-spectrum"><div class="bmi-pin" id="bmiPin"></div></div>
                    <div style="display:flex; justify-content:space-between; font-size:0.62rem; color:var(--muted); font-weight:600;">
                        <span>Under</span><span>Healthy</span><span>Over</span><span>High</span>
                    </div>
                </div>

                <div style="display:grid; grid-template-columns:1fr 1fr; gap:0.65rem;">
                    <div>
                        <label class="field-lbl">Goal Weight</label>
                        <div class="input-shell">
                            <input type="number" id="inpGoalWeight" class="field-inp has-unit" placeholder="75">
                            <span class="inp-unit">kg</span>
                        </div>
                    </div>
                    <div>
                        <label class="field-lbl">Target Date</label>
                        <div class="input-shell">
                            <input type="date" id="inpTargetDate" class="field-inp">
                        </div>
                    </div>
                </div>

                <div id="livePlanPreview" class="live-plan-preview">
                    <div class="lp-tile">
                        <div style="font-size:0.64rem; color:var(--muted); font-weight:700; text-transform:uppercase;">Est. Daily Target</div>
                        <div class="display-num" style="font-size:1.15rem; font-weight:900; color:#fff; margin-top:0.1rem;"><span id="lpCal">0</span> kcal</div>
                    </div>
                    <div class="lp-tile">
                        <div style="font-size:0.64rem; color:var(--muted); font-weight:700; text-transform:uppercase;">Daily Protein</div>
                        <div class="display-num" style="font-size:1.15rem; font-weight:900; color:var(--red); margin-top:0.1rem;"><span id="lpProt">0</span> g</div>
                    </div>
                </div>

                <button type="button" id="btnSaveSetup" class="btn-primary">Launch My Plan &rarr;</button>
            </div>
        </div>
    </div>

    <!-- ==================== TOP HEADER ==================== -->
    <header class="app-header">
        <div class="header-inner">
            <div class="brand-lockup">
                <div class="brand-mark">PSH</div>
                <div class="brand-name">PSH <span>DIET</span></div>
            </div>
            <div class="header-badges">
                <button type="button" id="btnOpenCoach" class="btn-coach-mini"><span>✦</span> Coach</button>
                <div class="pill-badge" id="btnModeBadge" style="color:#fda4af; border-color:rgba(255,46,67,0.35);"><span id="lblMode">BULK</span></div>
                <div class="pill-badge" id="btnStreakBadge">🔥 <span id="lblStreak">1</span></div>
            </div>
        </div>
        <div id="slowNetBar">⚠️ Slow internet connection detected — AI scans may take a few extra seconds.</div>
    </header>

    <!-- ==================== TRACKER PAGE ==================== -->
    <main id="pageTracker" class="page active">
        <div class="week-bar" id="weekBar"></div>
        <div class="main-wrap">
            <div class="sec-header" style="margin-top:0.2rem;">
                <h2 id="lblGreeting">Hi, Athlete</h2>
                <span class="sec-link" id="btnEditGoal">Edit Goal &rsaquo;</span>
            </div>

            <!-- HERO CALORIE & MACRO CARD -->
            <div class="panel hero-card" style="text-align:center;">
                <div class="hero-top">
                    <span style="font-size:0.72rem; color:var(--muted); font-weight:700; text-transform:uppercase; letter-spacing:0.06em;">Daily Energy</span>
                    <span class="pct-badge" id="lblPctDone">0% of goal</span>
                </div>
                <div class="budget-grid">
                    <div><div class="b-stat-label">Eaten</div><div class="b-stat-num" id="valEaten">0</div><div class="b-stat-unit">kcal</div></div>
                    <div class="arc-box">
                        <svg width="196" height="114" viewBox="0 0 184 108">
                            <defs>
                                <linearGradient id="redGrad" x1="0%" y1="0%" x2="100%" y2="0%">
                                    <stop offset="0%" stop-color="#ff2e43"/>
                                    <stop offset="100%" stop-color="#fb7185"/>
                                </linearGradient>
                            </defs>
                            <path d="M 16 96 A 76 76 0 0 1 168 96" fill="none" stroke="rgba(255,255,255,0.08)" stroke-width="14" stroke-linecap="round"/>
                            <path id="gaugeProgressPath" class="arc-glow" d="M 16 96 A 76 76 0 0 1 168 96" fill="none" stroke="url(#redGrad)" stroke-width="14" stroke-linecap="round" stroke-dasharray="239" stroke-dashoffset="0"/>
                        </svg>
                        <div class="arc-center-text">
                            <div style="font-size:0.7rem; color:var(--muted); font-weight:700; text-transform:uppercase; letter-spacing:0.05em;">Remaining</div>
                            <div class="display-num" style="font-size:2.25rem; font-weight:900; line-height:1.05; letter-spacing:-0.03em;" id="valRemaining">0</div>
                            <div style="font-size:0.68rem; color:var(--muted); font-weight:600;">of <span id="valGoalCal">0</span> kcal</div>
                        </div>
                    </div>
                    <div><div class="b-stat-label">Burned</div><div class="b-stat-num" id="valBurned">0</div><div class="b-stat-unit">kcal</div></div>
                </div>

                <div class="macros-grid" style="margin-top:0.85rem;">
                    <div class="macro-box">
                        <div class="macro-lbl">Protein</div>
                        <div class="macro-val"><span id="valProt">0</span><span style="color:var(--muted); font-weight:600; font-size:0.72rem;"> / <span id="goalProt">0</span>g</span></div>
                        <div class="bar-track"><div class="bar-fill bar-prot" id="barProt"></div></div>
                    </div>
                    <div class="macro-box">
                        <div class="macro-lbl">Carbs</div>
                        <div class="macro-val"><span id="valCarb">0</span><span style="color:var(--muted); font-weight:600; font-size:0.72rem;"> / <span id="goalCarb">0</span>g</span></div>
                        <div class="bar-track"><div class="bar-fill bar-carb" id="barCarb"></div></div>
                    </div>
                    <div class="macro-box">
                        <div class="macro-lbl">Fat</div>
                        <div class="macro-val"><span id="valFat">0</span><span style="color:var(--muted); font-weight:600; font-size:0.72rem;"> / <span id="goalFat">0</span>g</span></div>
                        <div class="bar-track"><div class="bar-fill bar-fat" id="barFat"></div></div>
                    </div>
                </div>
            </div>

            <!-- INSTANT QUICK-ACTION STRIP -->
            <div class="quick-strip">
                <button type="button" id="qsScan" class="qs-btn primary-qs"><div class="qs-ico">📷</div><span>AI Scan</span></button>
                <button type="button" id="qsManual" class="qs-btn"><div class="qs-ico">✍️</div><span>Manual Add</span></button>
                <button type="button" id="qsSearch" class="qs-btn"><div class="qs-ico">🔍</div><span>AI Search</span></button>
            </div>

            <!-- MEALS -->
            <div class="sec-header"><h2>Today's Fuel</h2><span class="sec-link" id="btnEatenMore">+ Log &rsaquo;</span></div>
            <div id="emptyEatenCard" class="eaten-banner">
                <div style="width:54px; height:54px; margin:0 auto 0.7rem; border-radius:18px; background:rgba(255,46,67,0.18); border:1px solid rgba(255,46,67,0.4); display:flex; align-items:center; justify-content:center; font-size:1.6rem;">🍽️</div>
                <div class="brand-font" style="font-size:1.12rem; font-weight:800;">No meals logged yet</div>
                <div style="font-size:0.78rem; color:var(--muted); margin-top:0.2rem;">Snap a photo of your plate or add your meal in seconds.</div>
                <div class="eaten-cta-row">
                    <button type="button" id="btnLogNow" class="btn-primary" style="padding:0.82rem; font-size:0.86rem;">+ Log Meal</button>
                    <button type="button" id="btnScanEmpty" class="btn-dark-pill">📷 Scan Plate</button>
                </div>
            </div>
            <div id="filledEatenCard" class="panel" style="display:none;"><div id="mealsContainer"></div><button type="button" id="btnLogAnother" class="btn-soft-red">+ Log Another Meal</button></div>

            <!-- BURNED / ACTIVITY -->
            <div class="sec-header"><h2>Activity &amp; Burn</h2><span class="sec-link" id="btnBurnMore">Custom &rsaquo;</span></div>
            <div class="panel">
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.8rem;">
                    <div>
                        <div style="font-size:0.7rem; color:var(--muted); font-weight:700; text-transform:uppercase; letter-spacing:0.05em;">Active Burn</div>
                        <div class="display-num" style="font-size:1.75rem; font-weight:900; margin-top:0.1rem;"><span id="valBurnedCard">0</span> <span style="font-size:0.86rem; color:var(--muted); font-weight:700;">kcal</span></div>
                    </div>
                    <div style="width:46px; height:46px; border-radius:15px; background:var(--red-soft); border:1px solid rgba(255,46,67,0.35); display:flex; align-items:center; justify-content:center; font-size:1.35rem;">🔥</div>
                </div>
                <div style="display:flex; justify-content:space-between; font-size:0.74rem; color:var(--muted); margin-bottom:0.35rem;">
                    <span id="lblWorkoutText">0 kcal burned</span><span>Daily Goal: 400 kcal</span>
                </div>
                <div class="bar-track"><div class="bar-fill bar-prot" id="barBurn"></div></div>
                <div class="wk-chips">
                    <button type="button" class="wk-chip" data-burn="150">+150 Walk</button>
                    <button type="button" class="wk-chip" data-burn="300">+300 Gym</button>
                    <button type="button" class="wk-chip" id="btnAddWorkout" style="color:#fda4af; border-color:rgba(255,46,67,0.35);">+ Custom</button>
                </div>
            </div>

            <!-- HYDRATION -->
            <div class="sec-header"><h2>Hydration</h2><span class="sec-link" id="btnFillWater">Fill 64 oz &rsaquo;</span></div>
            <div class="panel">
                <div style="display:flex; justify-content:space-between; align-items:baseline;">
                    <div>
                        <div style="font-size:0.7rem; color:var(--muted); font-weight:700; text-transform:uppercase; letter-spacing:0.05em;">Water Intake</div>
                        <div class="display-num" style="font-size:1.7rem; font-weight:900; margin-top:0.1rem;"><span id="valWaterOz">0</span> <span style="font-size:0.86rem; color:var(--muted); font-weight:700;">/ 64 fl oz</span></div>
                    </div>
                    <span style="font-size:0.74rem; color:#fda4af; font-weight:700;" id="lblWaterCups">0 / 8 cups</span>
                </div>
                <div class="water-cups" id="waterCupsBox"></div>
            </div>

            <!-- WEIGHT & ROADMAP -->
            <div class="sec-header"><h2>Physique Roadmap</h2><span class="sec-link" id="btnWeightMore">Edit &rsaquo;</span></div>
            <div class="panel">
                <div style="display:flex; justify-content:space-between; align-items:center; gap:0.5rem; padding-bottom:0.9rem; border-bottom:1px solid var(--border);">
                    <div>
                        <div style="font-size:0.7rem; color:var(--muted); font-weight:700; text-transform:uppercase; letter-spacing:0.05em;">Current Weight</div>
                        <div class="display-num" style="font-size:1.8rem; font-weight:900; margin:0.1rem 0;"><span id="valCurWeight">0</span> <span style="font-size:0.88rem; color:var(--muted); font-weight:700;">kg</span></div>
                        <div style="font-size:0.75rem; color:var(--muted);">BMI: <strong style="color:#fff;" id="valBmiSmall">0</strong></div>
                    </div>
                    <button type="button" id="btnUpdateWeight" class="btn-update-wt">+ Update</button>
                </div>
                <div style="display:flex; justify-content:space-between; align-items:center; padding-top:0.85rem; font-size:0.82rem;">
                    <span style="color:var(--muted);">Goal: <strong style="color:#fff;" id="valGoalWeight">0 kg</strong></span>
                    <span style="color:var(--muted);"><span id="lblGainLose">To Gain</span>: <strong style="color:var(--red);" id="valWeightDiff">0 kg</strong></span>
                </div>
                <div class="cal-box">
                    <div style="display:flex; justify-content:space-between; align-items:center; font-size:0.75rem;">
                        <span>📅 Target: <strong style="color:#fff;" id="lblTargetDate">--</strong></span>
                        <span style="color:var(--red); font-weight:800;" id="lblDaysLeft">0 days left</span>
                    </div>
                    <div class="cal-grid" id="targetCalGrid"></div>
                </div>
            </div>

            <!-- MOOD -->
            <div class="sec-header"><h2>Energy &amp; Mood</h2><span class="sec-link" id="lblMoodStatus">Check in</span></div>
            <div class="panel">
                <div class="mood-list" id="moodList">
                    <div class="mood-btn" data-mood="Energized 🔥"><span>🔥</span><span>Peak</span></div>
                    <div class="mood-btn" data-mood="Great 😊"><span>😊</span><span>Great</span></div>
                    <div class="mood-btn" data-mood="Neutral 😐"><span>😐</span><span>Okay</span></div>
                    <div class="mood-btn" data-mood="Tired 😴"><span>😴</span><span>Low</span></div>
                </div>
                <button type="button" id="btnLogMood" class="btn-soft-red" style="margin-top:0.1rem;">+ Save Check-In</button>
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

    <!-- ==================== HISTORY PAGE ==================== -->
    <section id="pageHistory" class="page">
        <div class="main-wrap">
            <div class="sec-header" style="margin-top:0.25rem;"><h2>Progress &amp; History</h2><span class="sec-link" id="btnResetAll" style="color:var(--red);">Reset All</span></div>
            <p style="font-size:0.8rem; color:var(--muted); margin-bottom:1rem;">Everyday breakdown of your scanned and logged meals.</p>
            <div id="historyList"></div>
        </div>
    </section>

    <!-- ==================== FLOATING GLASS DOCK ==================== -->
    <nav class="bottom-bar">
        <a href="javascript:void(0)" class="tab-link active" id="navTracker"><svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1"><path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"></path></svg><span>Tracker</span></a>
        <a href="javascript:void(0)" class="tab-link" id="navFasting"><svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1"><circle cx="12" cy="12" r="10"></circle><polyline points="12 6 12 12 16 14"></polyline></svg><span>Workout</span></a>
        <div class="scan-fab" id="fabCamera"><svg width="25" height="25" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"></path><circle cx="12" cy="13" r="4"></circle></svg></div>
        <a href="javascript:void(0)" class="tab-link" id="navRecipes"><svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1"><path d="M18 8h1a4 4 0 0 1 0 8h-1"></path><path d="M2 8h16v9a4 4 0 0 1-4 4H6a4 4 0 0 1-4-4V8z"></path></svg><span>Log Food</span></a>
        <a href="javascript:void(0)" class="tab-link" id="navProgress"><svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1"><circle cx="12" cy="12" r="10"></circle><path d="M8 14s1.5 2 4 2 4-2 4-2"></path></svg><span>Progress</span></a>
    </nav>

    <!-- ==================== FOOD LOGGER SHEET ==================== -->
    <div class="overlay" id="foodOverlay">
        <div class="sheet">
            <div style="width:42px; height:4px; background:rgba(255,255,255,0.2); border-radius:4px; margin:0 auto 1rem;"></div>
            <div class="search-bar">
                <span style="color:var(--muted);">🔍</span>
                <input type="text" id="foodSearch" placeholder="Search any food &amp; press Enter (e.g. Rajma Chawal)...">
                <button type="button" id="btnSearchGo" style="background:linear-gradient(135deg,var(--red),var(--red-2)); color:#fff; border:none; border-radius:999px; padding:0.4rem 0.8rem; font-size:0.74rem; font-weight:800; cursor:pointer; flex-shrink:0;">AI Find</button>
                <button type="button" id="btnClearSearch" style="display:none; background:none; border:none; color:var(--muted); font-size:1.2rem; cursor:pointer;">&times;</button>
            </div>
            <div class="tabs-row">
                <div class="tab-opt active" data-tab="forYou">👍 For You</div>
                <div class="tab-opt" data-tab="manual">✍️ Manual Add</div>
                <div class="tab-opt" data-tab="history">History</div>
                <div class="tab-opt" data-tab="myFood">My Food</div>
            </div>
            <div class="quick-actions">
                <div class="qa-card" id="qaScan"><span>🍏</span><span>Scan food</span></div>
                <div class="qa-card" id="qaManual"><span>✍️</span><span>Manual Add</span></div>
                <div class="qa-card" id="qaSay"><span>🎙️</span><span>Say Food</span></div>
                <div class="qa-card" id="qaBarcode"><span>║▌║</span><span>Label</span></div>
            </div>
            <div id="sheetListArea"></div>
        </div>
    </div>

    <!-- ==================== UNIVERSAL MODAL ==================== -->
    <div class="overlay" id="mainOverlay">
        <div class="sheet">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.85rem;"><h3 id="modalHeadTitle" style="font-size:1.15rem; font-weight:800;">PSH Diet</h3><button type="button" id="btnCloseModal" style="background:none; border:none; color:#fff; font-size:1.6rem; cursor:pointer; padding:0 0.4rem;">&times;</button></div>
            <div class="loader" id="modalSpinner"></div>
            <div id="modalContent"></div>
        </div>
    </div>

    <script>
        (function() {
            var TODAY = new Date().toISOString().split('T')[0];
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
                    var key = d.toISOString().split('T')[0];
                    var hasLog = historyData[key] && historyData[key].meals && historyData[key].meals.length > 0;
                    html += '<div class="day-item ' + (key === activeDate ? 'active' : '') + (hasLog ? ' has-log' : '') + '" data-date="' + key + '"><span class="d-name">' + names[d.getDay()] + '</span><div class="d-num">' + d.getDate() + '</div><div class="day-dot"></div></div>';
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

            function updateSetupPreviews() {
                var h = Number(document.getElementById('inpHeight').value);
                var w = Number(document.getElementById('inpWeight').value);
                var gw = Number(document.getElementById('inpGoalWeight').value) || w;
                if (h > 80 && w > 20) {
                    var bmiVal = w / ((h / 100) * (h / 100));
                    var bmi = bmiVal.toFixed(1);
                    var st = bmiVal < 18.5 ? 'Underweight' : bmiVal < 25 ? 'Healthy Weight' : bmiVal < 30 ? 'Overweight' : 'Obese';
                    document.getElementById('bmiBox').style.display = 'block';
                    document.getElementById('bmiPreviewVal').innerText = bmi;
                    document.getElementById('bmiPreviewStatus').innerText = st;
                    var pinPct = Math.max(4, Math.min(96, ((bmiVal - 15) / 20) * 100));
                    document.getElementById('bmiPin').style.left = pinPct + '%';

                    var cal = Math.max(1200, Math.round(w * 32) + (goalMode === 'bulk' ? 450 : goalMode === 'cut' ? -450 : 0));
                    var prot = Math.round((gw || w) * 2.0);
                    document.getElementById('livePlanPreview').style.display = 'grid';
                    document.getElementById('lpCal').innerText = cal;
                    document.getElementById('lpProt').innerText = prot;
                }
            }

            function setModeUI(m) {
                goalMode = m;
                document.querySelectorAll('.mode-opt').forEach(function(el) {
                    el.classList.toggle('active', el.dataset.mode === m);
                });
                updateSetupPreviews();
            }
            document.querySelectorAll('.mode-opt').forEach(function(el) {
                el.addEventListener('click', function() { setModeUI(el.dataset.mode); });
            });
            ['inpHeight', 'inpWeight', 'inpGoalWeight'].forEach(function(id) {
                document.getElementById(id).addEventListener('input', updateSetupPreviews);
            });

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
                    updateSetupPreviews();
                }
                document.getElementById('setupScreen').style.display = 'block';
            }

            document.getElementById('btnSaveSetup').addEventListener('click', function() {
                var name = document.getElementById('inpName').value.trim() || 'Athlete';
                var h = Number(document.getElementById('inpHeight').value);
                var w = Number(document.getElementById('inpWeight').value);
                var gw = Number(document.getElementById('inpGoalWeight').value);
                var tDate = document.getElementById('inpTargetDate').value;
                if (!h || !w || !gw || !tDate) { toast('Please fill all fields including target date'); return; }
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
                var now = new Date(TODAY + 'T00:00:00');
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
                    var cls = d === goalDayNum ? 'goal-day' : ds === TODAY ? 'today' : '';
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
                document.getElementById('lblMoodStatus').innerText = day.mood || 'Check in';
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
                var pctDone = Math.min(999, Math.round((eaten / Math.max(1, totalBudget)) * 100));
                document.getElementById('lblPctDone').innerText = pctDone + '% of goal';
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
                        return '<div class="meal-item"><div style="flex:1; min-width:0;"><div class="meal-title">' + m.name + '</div><div class="macro-pills"><span class="m-pill p">P ' + (Math.round(bProt*q*10)/10) + 'g</span><span class="m-pill">C ' + (Math.round(bCarb*q*10)/10) + 'g</span><span class="m-pill">F ' + (Math.round(bFat*q*10)/10) + 'g</span></div><div class="stepper-box"><button type="button" class="step-btn" data-action="dec" data-idx="' + idx + '">−</button><span style="font-size:0.8rem; font-weight:800; min-width:34px; text-align:center;">' + q + 'x</span><button type="button" class="step-btn" data-action="inc" data-idx="' + idx + '">+</button></div></div><div style="display:flex; align-items:center; gap:0.55rem; flex-shrink:0;"><strong class="display-num" style="color:var(--red); font-size:1rem;">' + Math.round(bCal*q) + ' <span style="font-size:0.7rem; color:var(--muted);">kcal</span></strong><button type="button" class="remove-btn" data-action="del" data-idx="' + idx + '">&times;</button></div></div>';
                    }).join('');
                }

                document.getElementById('lblWorkoutText').innerText = day.burned + ' kcal burned';
                document.getElementById('barBurn').style.width = Math.min(100, (day.burned / 400) * 100) + '%';
                document.getElementById('valWaterOz').innerText = day.waterCups * 8;
                document.getElementById('lblWaterCups').innerText = day.waterCups + ' / 8 cups';
                var cupsHtml = '';
                for (var i = 0; i < 8; i++) {
                    cupsHtml += '<div class="cup ' + (i < day.waterCups ? 'active' : '') + '" data-cup="' + (i+1) + '">' + (i === day.waterCups ? '+' : '') + '</div>';
                }
                document.getElementById('waterCupsBox').innerHTML = cupsHtml;

                document.getElementById('valCurWeight').innerText = profile.weight;
                document.getElementById('valGoalWeight').innerText = profile.goalWeight + ' kg';
                document.getElementById('valBmiSmall').innerText = profile.bmi;
                document.getElementById('lblGainLose').innerText = profile.goalWeight >= profile.weight ? 'To Gain' : 'To Lose';
                document.getElementById('valWeightDiff').innerText = Math.abs(profile.goalWeight - profile.weight).toFixed(1) + ' kg';
                renderCalendar();
                renderWeekBar();
            }

            document.getElementById('mealsContainer').addEventListener('click', function(e) {
                var btn = e.target.closest('[data-action]');
                if (!btn) return;
                var idx = Number(btn.dataset.idx), act = btn.dataset.action, day = historyData[activeDate], meal = day.meals[idx];
                if (!meal) return;
                if (act === 'del') {
                    day.meals.splice(idx, 1); persist(); renderDashboard(); toast('Meal removed'); return;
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
                    day.meals.splice(idx, 1); toast('Meal removed');
                } else {
                    meal.qty = nextQty;
                    meal.calories = Math.round(meal.baseCal * nextQty);
                    meal.protein = Math.round(meal.baseProt * nextQty * 10) / 10;
                    meal.carbs = Math.round(meal.baseCarb * nextQty * 10) / 10;
                    meal.fats = Math.round(meal.baseFat * nextQty * 10) / 10;
                    toast('Updated to ' + nextQty + 'x');
                }
                persist(); renderDashboard();
            });

            document.querySelectorAll('.wk-chip[data-burn]').forEach(function(btn) {
                btn.addEventListener('click', function() {
                    var b = Number(btn.dataset.burn);
                    historyData[activeDate].burned += b;
                    persist(); renderDashboard(); toast('+' + b + ' kcal burned!');
                });
            });

            document.getElementById('waterCupsBox').addEventListener('click', function(e) {
                var cup = e.target.closest('.cup');
                if (!cup) return;
                var n = Number(cup.dataset.cup), day = historyData[activeDate];
                day.waterCups = (day.waterCups === n) ? n - 1 : n;
                persist(); renderDashboard();
            });
            document.getElementById('btnFillWater').addEventListener('click', function() {
                historyData[activeDate].waterCups = 8; persist(); renderDashboard(); toast('64 fl oz goal done!');
            });
            document.getElementById('moodList').addEventListener('click', function(e) {
                var btn = e.target.closest('.mood-btn');
                if (!btn) return;
                historyData[activeDate].mood = btn.dataset.mood;
                persist(); renderDashboard(); toast('Mood: ' + btn.dataset.mood);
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
            document.getElementById('btnStreakBadge').addEventListener('click', function() { showPage('pageHistory', 'navProgress'); });
            document.getElementById('navRecipes').addEventListener('click', function() { openFoodSheet('forYou'); });
            document.getElementById('navFasting').addEventListener('click', openWorkoutSheet);
            document.getElementById('fabCamera').addEventListener('click', triggerCameraPicker);
            document.getElementById('qsScan').addEventListener('click', triggerCameraPicker);
            document.getElementById('btnScanEmpty').addEventListener('click', triggerCameraPicker);
            document.getElementById('qsManual').addEventListener('click', function() { openFoodSheet('manual'); });
            document.getElementById('qsSearch').addEventListener('click', function() { openFoodSheet('forYou'); setTimeout(function() { document.getElementById('foodSearch').focus(); }, 180); });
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
            document.getElementById('qaManual').addEventListener('click', function() { renderSheetTab('manual'); });
            document.getElementById('qaSay').addEventListener('click', function() { renderSheetTab('sayFood'); });
            document.getElementById('qaBarcode').addEventListener('click', function() { closeFoodSheet(); triggerCameraPicker(); });

            function renderManualForm(area, defaultName) {
                area.innerHTML = '<div style="background:rgba(255,255,255,0.03); border:1px solid var(--border); padding:1rem; border-radius:18px;">' +
                    '<div style="font-weight:800; font-size:0.95rem; margin-bottom:0.3rem;">✍️ Manual Food Entry</div>' +
                    '<p style="font-size:0.74rem; color:var(--muted); margin-bottom:0.8rem;">Type any food name &amp; macros (or tap AI Fill) and adjust quantity.</p>' +
                    '<div style="display:flex; gap:0.45rem; margin-bottom:0.6rem;">' +
                        '<input type="text" id="qlName" class="field-inp" value="' + (defaultName || '') + '" placeholder="Food Name (e.g. Paneer Tikka, Dal)" style="margin-bottom:0; flex:1;">' +
                        '<button type="button" id="btnAiFillManual" style="background:var(--red-soft); border:1px solid rgba(255,46,67,0.4); color:#fda4af; padding:0 0.78rem; border-radius:13px; font-size:0.76rem; font-weight:800; cursor:pointer; white-space:nowrap;">✦ AI Fill</button>' +
                    '</div>' +
                    '<div style="display:grid; grid-template-columns:1fr 1fr; gap:0.55rem; margin-top:0.6rem;">' +
                        '<input type="number" id="qlCal" class="field-inp" placeholder="Calories per 1x" style="margin-bottom:0.5rem;">' +
                        '<input type="number" id="qlProt" class="field-inp" placeholder="Protein (g)" style="margin-bottom:0.5rem;">' +
                        '<input type="number" id="qlCarb" class="field-inp" placeholder="Carbs (g)" style="margin-bottom:0.5rem;">' +
                        '<input type="number" id="qlFat" class="field-inp" placeholder="Fats (g)" style="margin-bottom:0.5rem;">' +
                    '</div>' +
                    '<div style="display:flex; align-items:center; justify-content:space-between; background:rgba(5,5,8,0.6); border:1px solid var(--border); padding:0.55rem 0.8rem; border-radius:13px; margin:0.55rem 0 0.85rem;">' +
                        '<span style="font-size:0.82rem; color:var(--muted); font-weight:700;">Quantity:</span>' +
                        '<div class="stepper-box" style="margin-top:0;">' +
                            '<button type="button" class="step-btn" id="manQtyDec">−</button>' +
                            '<span id="manQtyLabel" style="font-size:0.86rem; font-weight:900; min-width:36px; text-align:center;">1x</span>' +
                            '<button type="button" class="step-btn" id="manQtyInc">+</button>' +
                        '</div>' +
                    '</div>' +
                    '<button type="button" id="btnPreviewManual" class="btn-soft-red" style="margin-top:0; margin-bottom:0.6rem;">Adjust &amp; Preview Item</button>' +
                    '<button type="button" id="btnSubmitQuick" class="btn-primary">+ Save &amp; Log Meal</button>' +
                '</div>';

                var manQty = 1;
                function syncManQty() { document.getElementById('manQtyLabel').innerText = manQty + 'x'; }
                document.getElementById('manQtyDec').addEventListener('click', function() {
                    manQty = Math.max(0.5, Math.round((manQty - 0.5) * 10) / 10); syncManQty();
                });
                document.getElementById('manQtyInc').addEventListener('click', function() {
                    manQty = Math.round((manQty + 0.5) * 10) / 10; syncManQty();
                });

                document.getElementById('btnAiFillManual').addEventListener('click', async function() {
                    var nm = document.getElementById('qlName').value.trim();
                    if (!nm) { toast('Type a food name first'); return; }
                    var fillBtn = document.getElementById('btnAiFillManual');
                    fillBtn.innerText = '...';
                    try {
                        var res = await safeFetch('/parse_text_food', {
                            method: 'POST', headers: { 'Content-Type': 'application/json' },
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
                    } catch (e) { toast('Could not auto-fill — enter macros manually'); }
                    fillBtn.innerText = '✦ AI Fill';
                });

                function readManualItem() {
                    var name = document.getElementById('qlName').value.trim();
                    var cal = Number(document.getElementById('qlCal').value || 0);
                    var prot = Number(document.getElementById('qlProt').value || 0);
                    var carb = Number(document.getElementById('qlCarb').value || 0);
                    var fat = Number(document.getElementById('qlFat').value || 0);
                    if (!name || cal <= 0) { toast('Enter food name and calories'); return null; }
                    return { name: name, calories: cal, protein: prot, carbs: carb, fats: fat, qty: manQty };
                }

                document.getElementById('btnPreviewManual').addEventListener('click', function() {
                    var it = readManualItem(); if (it) openMultiAdjuster([it]);
                });
                document.getElementById('btnSubmitQuick').addEventListener('click', function() {
                    var it = readManualItem(); if (!it) return;
                    customFoods.unshift({ name: it.name, calories: it.calories, protein: it.protein, carbs: it.carbs, fats: it.fats });
                    pushMeal(it, it.qty); closeFoodSheet();
                });
            }

            function renderSheetTab(tab) {
                document.querySelectorAll('.tab-opt').forEach(function(t) { t.classList.toggle('active', t.dataset.tab === tab); });
                var area = document.getElementById('sheetListArea');
                if (tab === 'forYou') drawPresetList(customFoods.concat(DEFAULT_FOODS));
                else if (tab === 'manual') renderManualForm(area, document.getElementById('foodSearch').value.trim());
                else if (tab === 'myFood') {
                    if (!customFoods.length) area.innerHTML = '<p style="text-align:center; color:var(--muted); font-size:0.84rem; padding:1.2rem 0;">No custom foods yet. Use Manual Add to save one.</p>';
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
                    if (!past.length) area.innerHTML = '<p style="text-align:center; color:var(--muted); font-size:0.84rem; padding:1.2rem 0;">No meal history yet.</p>';
                    else drawPresetList(past.slice(-12).reverse());
                } else if (tab === 'sayFood') {
                    area.innerHTML = '<div style="background:rgba(255,255,255,0.03); border:1px solid var(--border); padding:1rem; border-radius:18px;"><div style="font-weight:800; font-size:0.95rem; margin-bottom:0.3rem;">🎙️ Describe Any Food</div><p style="font-size:0.76rem; color:var(--muted); margin-bottom:0.8rem;">AI finds any food you type and lets you adjust the quantity of each item.</p><input type="text" id="sayInp" class="field-inp" placeholder="e.g. 2 paneer paratha with 1 cup curd" style="margin-bottom:0.7rem;"><button type="button" id="btnRunSay" class="btn-primary">Find Food &amp; Adjust Quantity</button></div>';
                    document.getElementById('btnRunSay').addEventListener('click', function() {
                        var q = document.getElementById('sayInp').value.trim(); if (q) runTextFoodAI(q);
                    });
                }
            }

            function drawPresetList(list, query) {
                query = query || '';
                visiblePresets = list;
                var area = document.getElementById('sheetListArea');
                var html = '';
                if (query.trim().length > 0) {
                    html += '<div class="preset-card" style="border-color:rgba(255,46,67,0.45); background:rgba(255,46,67,0.1);" id="aiSearchRow"><div><div style="font-weight:800; font-size:0.88rem;">✦ AI Find Any Food: "' + query + '"</div><div style="font-size:0.73rem; color:var(--muted);">Look up nutrition &amp; adjust quantity</div></div><button type="button" class="add-circle" style="background:var(--red); color:#fff;">&rarr;</button></div>';
                }
                if (list.length === 0 && query.trim().length > 0) {
                    html += '<p style="text-align:center; color:var(--muted); font-size:0.8rem; padding:0.5rem 0;">Not in saved list — tap <strong>AI Find</strong> above to look up "' + query + '".</p>';
                }
                html += list.map(function(item, i) {
                    return '<div class="preset-card" data-pidx="' + i + '"><div style="flex:1; cursor:pointer;"><div style="font-weight:700; font-size:0.88rem;">' + item.name + '</div><div style="font-size:0.73rem; color:var(--muted); margin-top:0.15rem;"><span style="color:var(--red);">✔</span> ' + item.calories + ' kcal • P: ' + item.protein + 'g • C: ' + item.carbs + 'g • F: ' + item.fats + 'g</div></div><button type="button" class="add-circle">+</button></div>';
                }).join('');
                area.innerHTML = html;
                var aiRow = document.getElementById('aiSearchRow');
                if (aiRow) aiRow.addEventListener('click', function() { runTextFoodAI(query); });
            }

            document.getElementById('sheetListArea').addEventListener('click', function(e) {
                var card = e.target.closest('[data-pidx]'); if (!card) return;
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
                if (e.key === 'Enter') { e.preventDefault(); runSearchQuery(); }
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
                persist(); renderDashboard();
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
                openModal(pendingItems.length > 1 ? 'Adjust ' + pendingItems.length + ' Foods' : 'Adjust Quantity • ' + pendingItems[0].name, false);
                drawPendingItems();
            }

            function drawPendingItems() {
                var tCal = 0, tProt = 0, tCarb = 0, tFat = 0;
                var rows = pendingItems.map(function(it, idx) {
                    var c = Math.round(it.calories * it.qty), p = Math.round(it.protein * it.qty * 10) / 10, cb = Math.round(it.carbs * it.qty * 10) / 10, f = Math.round(it.fats * it.qty * 10) / 10;
                    tCal += c; tProt += p; tCarb += cb; tFat += f;
                    return '<div style="background:rgba(255,255,255,0.04); border:1px solid var(--border); border-radius:16px; padding:0.9rem; margin-bottom:0.65rem;"><div style="display:flex; justify-content:space-between; align-items:flex-start; gap:0.5rem;"><div><div style="font-weight:800; font-size:0.92rem;">' + it.name + '</div><div style="font-size:0.74rem; color:var(--muted); margin-top:0.15rem;"><strong style="color:var(--red);">' + c + ' kcal</strong> • P: ' + p + 'g • C: ' + cb + 'g • F: ' + f + 'g</div></div><div class="stepper-box" style="margin-top:0;"><button type="button" class="step-btn" data-pact="dec" data-pidx="' + idx + '">−</button><span style="font-size:0.82rem; font-weight:800; min-width:34px; text-align:center;">' + it.qty + 'x</span><button type="button" class="step-btn" data-pact="inc" data-pidx="' + idx + '">+</button></div></div></div>';
                }).join('');
                var body = document.getElementById('modalContent');
                body.innerHTML = '<p style="font-size:0.76rem; color:var(--muted); margin-bottom:0.75rem;">Adjust each food quantity (− / +) before logging:</p><div id="pendingListWrap">' + rows + '</div><div style="display:grid; grid-template-columns:repeat(4,1fr); gap:0.5rem; text-align:center; background:rgba(255,46,67,0.08); border:1px solid rgba(255,46,67,0.3); padding:0.8rem; border-radius:14px; margin:0.85rem 0 1rem;"><div><div style="font-size:0.68rem; color:var(--muted);">Total Cal</div><strong>' + Math.round(tCal) + '</strong></div><div><div style="font-size:0.68rem; color:var(--muted);">Protein</div><strong style="color:var(--red);">' + (Math.round(tProt*10)/10) + 'g</strong></div><div><div style="font-size:0.68rem; color:var(--muted);">Carbs</div><strong>' + (Math.round(tCarb*10)/10) + 'g</strong></div><div><div style="font-size:0.68rem; color:var(--muted);">Fats</div><strong>' + (Math.round(tFat*10)/10) + 'g</strong></div></div><button type="button" id="btnConfirmPending" class="btn-primary">+ Log ' + pendingItems.length + ' Item' + (pendingItems.length > 1 ? 's' : '') + ' (' + Math.round(tCal) + ' kcal)</button>';
                document.getElementById('pendingListWrap').addEventListener('click', function(e) {
                    var btn = e.target.closest('[data-pact]'); if (!btn) return;
                    var idx = Number(btn.dataset.pidx), next = Math.round((pendingItems[idx].qty + (btn.dataset.pact === 'inc' ? 0.5 : -0.5)) * 10) / 10;
                    if (next <= 0) { pendingItems.splice(idx, 1); if (!pendingItems.length) { closeModal(); return; } }
                    else pendingItems[idx].qty = next;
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
                        method: 'POST', headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ text: text })
                    }, function() {
                        document.getElementById('modalContent').innerHTML = '<p style="text-align:center; font-size:0.8rem; color:#fda4af;">Slow internet connection — still looking up food...</p>';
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
                                ctx.fillStyle = '#ffffff'; ctx.fillRect(0, 0, canvas.width, canvas.height);
                                ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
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

            document.getElementById('camInput').addEventListener('change', async function(e) {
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
                        method: 'POST', headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ image: compressed.dataUrl })
                    }, function() {
                        document.getElementById('modalContent').innerHTML = '<p style="text-align:center; font-size:0.82rem; color:#fda4af;">⚠️ Slow internet connection — AI is identifying your food, please wait...</p>';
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
                } finally { e.target.value = ''; }
            });

            function openWorkoutSheet() {
                openModal('🔥 Log Burned Calories', false);
                document.getElementById('modalContent').innerHTML = '<label class="field-lbl">Workout / Activity Name</label><input type="text" id="inpWkName" class="field-inp" placeholder="e.g. 60 min Powerlifting / Walk"><label class="field-lbl">Calories Burned (kcal)</label><input type="number" id="inpWkCal" class="field-inp" placeholder="e.g. 300"><button type="button" id="btnSaveWk" class="btn-primary">+ Add Burned Calories</button>';
                document.getElementById('btnSaveWk').addEventListener('click', function() {
                    var kcal = Number(document.getElementById('inpWkCal').value || 0);
                    if (kcal > 0) {
                        historyData[activeDate].burned += kcal; persist(); renderDashboard(); closeModal(); toast('+' + kcal + ' kcal burned added!');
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
                    return '<div class="panel"><div style="display:flex; justify-content:space-between; align-items:center; padding-bottom:0.55rem; margin-bottom:0.6rem; border-bottom:1px solid var(--border);"><strong>' + (date === TODAY ? 'Today (' + date + ')' : date) + '</strong><strong style="color:var(--red);">' + cal + ' kcal</strong></div><div style="display:flex; justify-content:space-between; font-size:0.78rem; color:var(--muted); margin-bottom:0.6rem;"><span>Protein: <strong style="color:#fff;">' + p + 'g</strong></span><span>Carbs: <strong style="color:#fff;">' + c + 'g</strong></span><span>Fats: <strong style="color:#fff;">' + f + 'g</strong></span></div>' + (!d.meals.length ? '<div style="font-size:0.78rem; color:var(--muted);">No meals logged</div>' : d.meals.map(function(m) { return '<div style="font-size:0.82rem; padding:0.25rem 0;">• ' + (m.qty || 1) + 'x ' + m.name + ' (' + m.calories + ' kcal, ' + m.protein + 'g P)</div>'; }).join('')) + '</div>';
                }).join('');
            }
            document.getElementById('btnResetAll').addEventListener('click', function() {
                historyData = {}; ensureDay(TODAY); activeDate = TODAY; persist();
                renderWeekBar(); renderDashboard(); renderHistoryView(); toast('All history reset to 0');
            });

            function formatReply(txt) {
                return txt.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
                    .replace(/###\s*(.+)/g, '<div style="font-weight:800; color:var(--red); margin:0.55rem 0 0.25rem;">$1</div>')
                    .replace(/\*\*(.+?)\*\*/g, '<strong style="color:#fff;">$1</strong>')
                    .replace(/^\*\s+(.+)/gm, '<div style="padding-left:0.75rem; margin:0.2rem 0;">• $1</div>')
                    .replace(/\n/g, '<br>');
            }
            function drawChat() {
                var box = document.getElementById('chatStream'); if (!box) return;
                box.innerHTML = chatHistory.map(function(m) {
                    if (m.role === 'user') return '<div class="msg-user">' + m.text + '</div>';
                    if (m.role === 'typing') return '<div class="msg-ai">Thinking...</div>';
                    return '<div class="msg-ai">' + formatReply(m.text) + '</div>';
                }).join('');
                box.scrollTop = box.scrollHeight;
            }
            async function sendChat(msgText) {
                var inp = document.getElementById('coachInp'), q = (msgText || inp.value).trim();
                if (!q) return; inp.value = '';
                chatHistory.push({ role: 'user', text: q }, { role: 'typing', text: '' });
                drawChat();
                try {
                    var res = await safeFetch('/coach_chat', {
                        method: 'POST', headers: { 'Content-Type': 'application/json' },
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
                    chatHistory.push({ role: 'ai', text: 'Hey **' + nm + '**! Your **' + md + '** target is **' + cl + ' kcal/day**. Ask me what to eat next to hit your remaining protein and calories.' });
                }
                document.getElementById('modalContent').innerHTML = '<div class="coach-banner"><div class="coach-icon">✦</div><div><div style="font-weight:800; font-size:0.92rem;">PSH AI Nutritionist</div><div style="font-size:0.74rem; color:#fda4af;">● Online • Synced with today\'s macros</div></div></div><div class="chat-box" id="chatStream"></div><div class="chips-scroll" id="coachChips"><button type="button" class="chip-btn" data-q="How am I doing on my macros today?">📊 Check my macros</button><button type="button" class="chip-btn" data-q="Suggest a high-protein meal for my remaining calories">🍗 High-protein meal</button><button type="button" class="chip-btn" data-q="Am I on track for my goal weight date?">📅 Goal weight pace</button></div><div style="display:flex; gap:0.5rem;"><input type="text" id="coachInp" placeholder="Ask your AI Coach..." style="flex:1; background:rgba(5,5,8,0.75); border:1px solid var(--border); color:#fff; padding:0.78rem 1rem; border-radius:999px; outline:none; font-size:0.88rem;"><button type="button" id="btnSendCoach" style="background:linear-gradient(135deg,var(--red),var(--red-2)); color:#fff; border:none; padding:0 1.25rem; border-radius:999px; font-weight:800; cursor:pointer;">Send</button></div>';
                drawChat();
                document.getElementById('coachChips').addEventListener('click', function(e) {
                    var c = e.target.closest('[data-q]'); if (c) sendChat(c.dataset.q);
                });
                document.getElementById('btnSendCoach').addEventListener('click', function() { sendChat(); });
                document.getElementById('coachInp').addEventListener('keydown', function(e) { if (e.key === 'Enter') sendChat(); });
            });

            if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js');
            if (!profile || !profile.name) openSetup(profile);
            else { renderWeekBar(); renderDashboard(); }
        })();
    </script>
</body>
</html>"""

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
        "background_color": "#050507",
        "theme_color": "#ff2e43",
        "icons": [
            {
                "src": "https://cdn-icons-png.flaticon.com/512/2921/2921822.png",
                "sizes": "512x512",
                "type": "image/png"
            }
        ]
    })

@app.route('/.well-known/assetlinks.json')
def assetlinks():
    return jsonify([
        {
            "relation": ["delegate_permission/common.handle_all_urls"],
            "target": {
                "namespace": "android_app",
                "package_name": "com.onrender.diet_counter.twa",
                "sha256_cert_fingerprints": [
                    "4A:C2:DF:43:56:2C:54:A0:83:9D:15:7A:4A:BA:94:C1:39:03:FD:07:52:E4:FB:41:C2:33:A9:A1:BE:D2:20:BD"
                ]
            }
        }
    ])

@app.route('/sw.js')
def service_worker():
    js = "self.addEventListener('install',()=>self.skipWaiting());self.addEventListener('activate',e=>e.waitUntil(clients.claim()));self.addEventListener('fetch',e=>{});"
    return js, 200, {'Content-Type': 'application/javascript'}

@app.route('/scan_food', methods=['POST'])
def scan_food():
    try:
        data = request.get_json(silent=True) or {}
        img_str = data.get('image', '')
        b64_part = img_str.split(',')[1] if ',' in img_str else img_str
        image_bytes = base64.b64decode(b64_part, validate=True)
        if len(image_bytes) > 8 * 1024 * 1024:
            return jsonify({"error": "Image is too large. Capture it again so it can be compressed."}), 413
        img = Image.open(BytesIO(image_bytes))
        img = ImageOps.exif_transpose(img).convert('RGB')
        img.thumbnail((1280, 1280), Image.Resampling.LANCZOS)
        optimized = BytesIO()
        img.save(optimized, format='JPEG', quality=82, optimize=True)
        optimized.seek(0)
        img = Image.open(optimized).convert('RGB')

        prompt = (
            'You are an expert nutritionist and food vision AI. Identify EVERY distinct food item or packaged nutrition label visible in this image. '
            'For each detected item, estimate nutrition for 1 standard unit/serving and set "qty" to how many units/servings are visible. '
            'Respond ONLY with valid JSON (no markdown backticks): '
            '{"items": [{"name": "Food Name", "qty": 1, "calories": 200, "protein": 10, "carbs": 25, "fats": 6}]}'
        )
        response = get_client().models.generate_content(model=AI_MODEL, contents=[img, prompt])
        parsed = parse_ai_json(response)
        if isinstance(parsed, dict) and 'items' in parsed:
            return jsonify(parsed)
        if isinstance(parsed, list):
            return jsonify({"items": parsed})
        return jsonify({"items": [parsed]})
    except Exception as e:
        app.logger.exception("AI food photo analysis failed")
        return jsonify({"error": str(e)}), 500

@app.route('/parse_text_food', methods=['POST'])
def parse_text_food():
    try:
        text = request.json.get('text', '')
        prompt = (
            f'Parse this meal description into separate distinct food items: "{text}". '
            'For each item, provide calories and macros for 1 standard unit and set "qty" to the requested quantity. '
            'Respond ONLY with valid JSON (no markdown backticks): '
            '{"items": [{"name": "Item 1", "qty": 1, "calories": 200, "protein": 10, "carbs": 25, "fats": 6}]}'
        )
        response = get_client().models.generate_content(model=AI_MODEL, contents=prompt)
        parsed = parse_ai_json(response)
        if isinstance(parsed, dict) and 'items' in parsed:
            return jsonify(parsed)
        return jsonify({"items": [parsed]})
    except Exception as e:
        app.logger.exception("AI text food analysis failed")
        return jsonify({"error": str(e)}), 500

@app.route('/coach_chat', methods=['POST'])
def coach_chat():
    try:
        data = request.json
        prompt = (
            f"User profile: {data.get('profile')}. Logged meals today: {data.get('todayMeals')}. "
            f"User asks: {data.get('message')}. "
            "Give a concise, encouraging, practical fitness and nutrition answer tailored to their Bulk/Cut/Maintain goal and target weight date."
        )
        response = get_client().models.generate_content(model=AI_MODEL, contents=prompt)
        return jsonify({"reply": response.text})
    except Exception as e:
        app.logger.exception("AI coach request failed")
        return jsonify({"reply": f"Error: {str(e)}"}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
