import os
import json
import base64
from io import BytesIO
from PIL import Image
from flask import Flask, request, jsonify
from google import genai

app = Flask(__name__)

def get_client():
    key = os.environ.get("GEMINI_API_KEY")
    if not key:
        raise ValueError("GEMINI_API_KEY is missing in Render Environment Variables.")
    return genai.Client(api_key=key)

HTML_TEMPLATE = '''<!DOCTYPE html>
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

        html {
            background: var(--bg);
            color: var(--text);
        }

        body {
            background: var(--bg);
            color: var(--text);
            padding-bottom: 100px;
            line-height: 1.4;
        }

        button, a, [data-action] {
            touch-action: manipulation;
        }

        /* ==================== SPLASH SCREEN ==================== */
        #splash {
            position: fixed;
            inset: 0;
            z-index: 9999;
            background: radial-gradient(circle at 50% 38%, #290d10 0%, #09090b 78%);
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            transition: opacity 0.45s ease, transform 0.45s ease;
        }
        #splash.fade-out {
            opacity: 0;
            transform: scale(1.04);
            pointer-events: none;
        }
        .splash-emblem {
            width: 84px;
            height: 84px;
            border-radius: 24px;
            background: #fafafa;
            color: var(--red);
            font-size: 1.85rem;
            font-weight: 900;
            letter-spacing: 1px;
            display: flex;
            align-items: center;
            justify-content: center;
            box-shadow: 0 20px 50px rgba(239, 68, 68, 0.4);
        }
        .splash-ig {
            margin-top: 1.6rem;
            display: inline-flex;
            align-items: center;
            gap: 0.55rem;
            padding: 0.55rem 1.2rem;
            border-radius: 999px;
            background: rgba(255, 255, 255, 0.06);
            border: 1px solid rgba(255, 255, 255, 0.14);
            color: #fff;
            text-decoration: none;
            font-size: 0.85rem;
            font-weight: 700;
        }
        .ig-badge {
            width: 22px;
            height: 22px;
            border-radius: 6px;
            background: radial-gradient(circle at 30% 107%, #fdf497 0%, #fdf497 5%, #fd5949 45%, #d6249f 60%, #285AEB 90%);
            display: inline-flex;
            align-items: center;
            justify-content: center;
        }

        /* ==================== TOAST & NETWORK BANNER ==================== */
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
        #toast.visible {
            top: 16px;
        }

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

        /* ==================== TOP HEADER ==================== */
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

        /* ==================== 7-DAY DATE STRIP ==================== */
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
        .day-item .d-name {
            font-size: 0.72rem;
            color: var(--muted);
            font-weight: 600;
        }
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
        .day-item.active .d-name {
            color: #fff;
        }
        .day-item.active .d-num {
            background: var(--red);
            border-color: var(--red);
            color: #fff;
        }

        /* ==================== MAIN CONTAINER & CARDS ==================== */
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
        .sec-header h2 {
            font-size: 1.15rem;
            font-weight: 800;
        }
        .sec-link {
            font-size: 0.82rem;
            color: var(--muted);
            font-weight: 600;
            cursor: pointer;
        }
        .panel {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 20px;
            padding: 1.25rem;
            margin-bottom: 0.85rem;
        }

        /* ==================== BUDGET CARD ==================== */
        .budget-grid {
            display: grid;
            grid-template-columns: 76px 1fr 76px;
            align-items: center;
            text-align: center;
        }
        .b-stat-label {
            font-size: 0.76rem;
            color: var(--muted);
        }
        .b-stat-num {
            font-size: 1.35rem;
            font-weight: 800;
            margin: 0.15rem 0;
        }
        .b-stat-unit {
            font-size: 0.72rem;
            color: var(--muted);
        }
        .arc-box {
            position: relative;
            width: 184px;
            height: 108px;
            margin: 0 auto;
        }
        .arc-center-text {
            position: absolute;
            bottom: 4px;
            left: 0;
            right: 0;
            text-align: center;
        }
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
        .macro-lbl {
            font-size: 0.78rem;
            color: var(--muted);
        }
        .macro-val {
            font-size: 0.85rem;
            font-weight: 800;
            margin: 0.2rem 0 0.38rem;
        }
        .bar-track {
            height: 5px;
            background: #27272a;
            border-radius: 999px;
            overflow: hidden;
        }
        .bar-fill {
            height: 100%;
            background: var(--red);
            width: 0%;
            transition: width 0.35s ease;
        }

        /* ==================== EATEN CARD ==================== */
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

        /* ==================== LOGGED MEAL ITEMS ==================== */
        .meal-item {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 0.65rem;
            padding: 0.85rem 0;
            border-bottom: 1px solid var(--border);
        }
        .meal-item:last-child {
            border-bottom: none;
        }
        .meal-title {
            font-size: 0.92rem;
            font-weight: 700;
            word-break: break-word;
        }
        .meal-sub {
            font-size: 0.75rem;
            color: var(--muted);
            margin-top: 0.15rem;
        }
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
        .step-btn:active {
            background: var(--red);
        }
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

        /* ==================== SOFT RED PILL BUTTONS ==================== */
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

        /* ==================== WATER CUPS ==================== */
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
        .cup.active {
            background: var(--red);
            color: #fff;
        }

        /* ==================== WEIGHT & CALENDAR ==================== */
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
        .cal-h {
            font-size: 0.65rem;
            color: var(--muted);
            font-weight: 700;
        }
        .cal-d {
            font-size: 0.72rem;
            padding: 0.32rem 0;
            border-radius: 7px;
            background: rgba(255, 255, 255, 0.03);
            color: var(--muted);
            font-weight: 600;
        }
        .cal-d.today {
            border: 1px solid #fff;
            color: #fff;
            font-weight: 800;
        }
        .cal-d.goal-day {
            background: var(--red);
            color: #fff;
            font-weight: 900;
        }

        /* ==================== MOOD SECTION ==================== */
        .mood-list {
            display: flex;
            justify-content: center;
            gap: 0.85rem;
            margin: 0.4rem 0 0.85rem;
        }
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

        /* ==================== BOTTOM NAVIGATION ==================== */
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
        .tab-link.active {
            color: var(--red);
        }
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

        /* ==================== SHEETS & MODALS ==================== */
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

        /* ==================== ONBOARDING ==================== */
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
        .field-lbl {
            display: block;
            font-size: 0.78rem;
            color: var(--muted);
            font-weight: 700;
            margin-bottom: 0.35rem;
        }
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
        .field-inp:focus {
            border-color: var(--red);
        }
        .mode-grid {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 0.5rem;
            margin-bottom: 1rem;
        }
        .mode-opt {
            background: var(--bg);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 0.75rem 0.35rem;
            text-align: center;
            cursor: pointer;
        }
        .mode-opt.active {
            background: var(--red-soft);
            border-color: var(--red);
        }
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
        .btn-primary:active {
            transform: translateY(3px);
            box-shadow: 0 1px 0 var(--red-dark);
        }

        /* ==================== FOOD SHEET & AI COACH ==================== */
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
        .search-bar input {
            width: 100%;
            background: none;
            border: none;
            color: #fff;
            outline: none;
            font-size: 0.92rem;
        }
        .tabs-row {
            display: flex;
            gap: 1.1rem;
            border-bottom: 1px solid var(--border);
            padding-bottom: 0.6rem;
            margin-bottom: 1rem;
            font-size: 0.85rem;
            font-weight: 700;
        }
        .tab-opt {
            color: var(--muted);
            cursor: pointer;
            padding-bottom: 0.3rem;
        }
        .tab-opt.active {
            color: var(--red);
            border-bottom: 2px solid var(--red);
        }
        .quick-actions {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 0.55rem;
            margin-bottom: 1.1rem;
        }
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
        .chips-scroll {
            display: flex;
            gap: 0.45rem;
            overflow-x: auto;
            padding-bottom: 0.6rem;
            margin-bottom: 0.5rem;
        }
        .chips-scroll::-webkit-scrollbar {
            display: none;
        }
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
        @keyframes spin {
            to { transform: rotate(360deg); }
        }

        .page {
            display: none;
        }
        .page.active {
            display: block;
        }
        .footer-credit {
            text-align: center;
            padding: 1rem 0 0.5rem;
        }
        .footer-credit a {
            display: inline-flex;
            align-items: center;
            gap: 0.45rem;
            background: var(--surface);
            border: 1px solid var(--border);
            color: #fff;
            text-decoration: none;
            padding: 0.45rem 0.95rem;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 700;
        }
    </style>
</head>
<body>

    <!-- SMOOTH INTRO SPLASH SCREEN -->
    <div id="splash">
        <div class="splash-emblem">PSH</div>
        <div style="font-size:1.35rem; font-weight:900; margin-top:1rem;">PSH <span style="color:var(--red);">Diet</span></div>
        <div style="font-size:0.78rem; color:var(--muted); margin-top:0.2rem;">Smart Nutrition & Transformation Tracker</div>
        <a href="https://instagram.com/prksh.fitness" target="_blank" class="splash-ig">
            <span class="ig-badge">
                <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.4"><rect x="2" y="2" width="20" height="20" rx="5" ry="5"></rect><path d="M16 11.37A4 4 0 1 1 12.63 8 4 4 0 0 1 16 11.37z"></path><line x1="17.5" y1="6.5" x2="17.51" y2="6.5"></line></svg>
            </span>
            <span>Built by prksh.fitness</span>
        </a>
    </div>

    <div id="toast">Saved!</div>
    <input type="file" id="camInput" accept="image/*" capture="environment" style="display:none;">

    <!-- FIRST-TIME ONBOARDING SETUP -->
    <div id="setupScreen">
        <div class="setup-card">
            <div style="display:flex; align-items:center; gap:0.5rem; margin-bottom:0.5rem;">
                <span style="background:var(--red); color:#fff; font-size:0.72rem; font-weight:900; padding:0.2rem 0.45rem; border-radius:6px;">PSH</span>
                <span style="font-size:0.78rem; font-weight:700; color:var(--red); text-transform:uppercase;">Transformation Setup</span>
            </div>
            <h2 style="font-size:1.3rem; font-weight:800; margin-bottom:0.25rem;">Personalize Your Plan</h2>
            <p style="font-size:0.8rem; color:var(--muted); margin-bottom:1rem;">Enter your name, Bulk/Cut goal, and target date to build your calorie & calendar roadmap.</p>

            <label class="field-lbl">Your Name</label>
            <input type="text" id="inpName" class="field-inp" placeholder="e.g. Om Prakash">

            <label class="field-lbl">Select Your Goal</label>
            <div class="mode-grid">
                <div class="mode-opt active" data-mode="bulk">
                    <div style="font-size:1.2rem;">💪</div>
                    <div style="font-size:0.82rem; font-weight:800; margin-top:0.2rem;">Bulk</div>
                    <div style="font-size:0.68rem; color:var(--muted);">Gain Muscle</div>
                </div>
                <div class="mode-opt" data-mode="cut">
                    <div style="font-size:1.2rem;">🔥</div>
                    <div style="font-size:0.82rem; font-weight:800; margin-top:0.2rem;">Cut</div>
                    <div style="font-size:0.68rem; color:var(--muted);">Lose Fat</div>
                </div>
                <div class="mode-opt" data-mode="maintain">
                    <div style="font-size:1.2rem;">⚖️</div>
                    <div style="font-size:0.82rem; font-weight:800; margin-top:0.2rem;">Maintain</div>
                    <div style="font-size:0.68rem; color:var(--muted);">Recomp</div>
                </div>
            </div>

            <div style="display:grid; grid-template-columns:1fr 1fr; gap:0.6rem;">
                <div>
                    <label class="field-lbl">Height (cm)</label>
                    <input type="number" id="inpHeight" class="field-inp" placeholder="175">
                </div>
                <div>
                    <label class="field-lbl">Current Weight (kg)</label>
                    <input type="number" id="inpWeight" class="field-inp" placeholder="70">
                </div>
            </div>

            <div id="bmiBox" style="display:none; background:var(--surface-2); border:1px solid var(--border); border-radius:14px; padding:0.85rem; text-align:center; margin-bottom:1rem;">
                <div style="font-size:0.72rem; color:var(--muted);">CALCULATED BMI</div>
                <div style="font-size:1.65rem; font-weight:800; color:var(--red); margin:0.15rem 0;" id="bmiPreviewVal">0.0</div>
                <div style="font-size:0.8rem; font-weight:700;" id="bmiPreviewStatus">Healthy Weight</div>
            </div>

            <div style="display:grid; grid-template-columns:1fr 1fr; gap:0.6rem;">
                <div>
                    <label class="field-lbl">Goal Weight (kg)</label>
                    <input type="number" id="inpGoalWeight" class="field-inp" placeholder="73.5">
                </div>
                <div>
                    <label class="field-lbl">Target Achieve Date</label>
                    <input type="date" id="inpTargetDate" class="field-inp">
                </div>
            </div>

            <button type="button" id="btnSaveSetup" class="btn-primary">Build My Plan &rarr;</button>
        </div>
    </div>

    <!-- TOP BAR -->
    <header class="app-header">
        <div class="header-inner">
            <button type="button" id="btnOpenCoach" class="btn-coach">
                <span style="color:var(--red); font-size:1rem;">✦</span> AI Coach
            </button>
            <div class="header-badges">
                <div class="pill-badge" id="btnModeBadge" style="color:var(--red);">👑 <span id="lblMode">BULK</span></div>
                <div class="pill-badge">🔥 <span id="lblStreak">1</span></div>
            </div>
        </div>
        <div id="slowNetBar">⚠️ Slow internet connection detected — AI scans may take a few extra seconds.</div>
    </header>

    <!-- ==================== 1. TRACKER VIEW ==================== -->
    <main id="pageTracker" class="page active">
        <div class="week-bar" id="weekBar"></div>

        <div class="main-wrap">
            <!-- BUDGET -->
            <div class="sec-header" style="margin-top:0.2rem;">
                <h2>Budget</h2>
                <span class="sec-link" id="lblGreeting">Hi, Athlete</span>
            </div>

            <div class="panel" style="text-align:center;">
                <div class="budget-grid">
                    <div>
                        <div class="b-stat-label">🍴 Eaten</div>
                        <div class="b-stat-num" id="valEaten">0</div>
                        <div class="b-stat-unit">kcal</div>
                    </div>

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

                    <div>
                        <div class="b-stat-label">🔥 Burned</div>
                        <div class="b-stat-num" id="valBurned">0</div>
                        <div class="b-stat-unit">kcal</div>
                    </div>
                </div>

                <div class="goal-chip" id="btnEditGoal">Goal: <span id="valGoalCal">0</span> kcal &rsaquo;</div>

                <div class="macros-grid">
                    <div>
                        <div class="macro-lbl">Carb</div>
                        <div class="macro-val"><span id="valCarb">0</span> / <span id="goalCarb">0</span> g</div>
                        <div class="bar-track"><div class="bar-fill" id="barCarb"></div></div>
                    </div>
                    <div>
                        <div class="macro-lbl">Protein</div>
                        <div class="macro-val"><span id="valProt">0</span> / <span id="goalProt">0</span> g</div>
                        <div class="bar-track"><div class="bar-fill" id="barProt"></div></div>
                    </div>
                    <div>
                        <div class="macro-lbl">Fat</div>
                        <div class="macro-val"><span id="valFat">0</span> / <span id="goalFat">0</span> g</div>
                        <div class="bar-track"><div class="bar-fill" id="barFat"></div></div>
                    </div>
                </div>
            </div>

            <!-- EATEN -->
            <div class="sec-header">
                <h2>Eaten</h2>
                <span class="sec-link" id="btnEatenMore">More &rsaquo;</span>
            </div>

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

            <div id="filledEatenCard" class="panel" style="display:none;">
                <div id="mealsContainer"></div>
                <button type="button" id="btnLogAnother" class="btn-soft-red">+ Log Another Meal</button>
            </div>

            <!-- BURNED -->
            <div class="sec-header">
                <h2>Burned</h2>
                <span class="sec-link" id="btnBurnMore">More &rsaquo;</span>
            </div>
            <div class="panel">
                <div style="font-size:0.8rem; color:var(--muted);">Calories Burned</div>
                <div style="font-size:1.55rem; font-weight:800; margin:0.2rem 0 0.85rem; padding-bottom:0.85rem; border-bottom:1px solid var(--border);">
                    <span id="valBurnedCard">0</span> <span style="font-size:0.95rem; font-weight:700;">kcal</span>
                </div>
                <div style="display:flex; align-items:center; gap:0.85rem;">
                    <div style="width:42px; height:42px; border-radius:12px; background:var(--red-soft); border:1px solid rgba(239,68,68,0.3); display:flex; align-items:center; justify-content:center; font-size:1.25rem; flex-shrink:0;">🏃</div>
                    <div style="flex:1;">
                        <div style="font-size:0.76rem; color:var(--muted);">Walk / Workout</div>
                        <div style="display:flex; justify-content:space-between; align-items:baseline; margin:0.15rem 0 0.35rem;">
                            <strong style="font-size:0.92rem;" id="lblWorkoutText">0 kcal burned</strong>
                            <span style="font-size:0.74rem; color:var(--muted);">Goal: 400 kcal</span>
                        </div>
                        <div class="bar-track"><div class="bar-fill" id="barBurn"></div></div>
                    </div>
                </div>
                <button type="button" id="btnAddWorkout" class="btn-soft-red">+ Add Workout</button>
            </div>

            <!-- WATER -->
            <div class="sec-header">
                <h2>Water</h2>
                <span class="sec-link" id="btnFillWater">More &rsaquo;</span>
            </div>
            <div class="panel">
                <div style="font-size:0.8rem; color:var(--muted);">Today's Intake</div>
                <div style="font-size:1.6rem; font-weight:800; margin-top:0.2rem;"><span id="valWaterOz">0</span> <span style="font-size:0.95rem; font-weight:700;">fl oz</span></div>
                <div class="water-cups" id="waterCupsBox"></div>
                <div style="border-top:1px solid var(--border); padding-top:0.7rem; font-size:0.8rem; color:var(--muted);">
                    Goal: <strong style="color:#fff;">64 fl oz</strong>
                </div>
            </div>

            <!-- WEIGHT & TARGET CALENDAR -->
            <div class="sec-header">
                <h2>Weight</h2>
                <span class="sec-link" id="btnWeightMore">More &rsaquo;</span>
            </div>
            <div class="panel">
                <div style="display:flex; justify-content:space-between; align-items:center; gap:0.5rem; padding-bottom:0.9rem; border-bottom:1px solid var(--border);">
                    <div>
                        <div style="font-size:0.8rem; color:var(--muted);">Current Weight</div>
                        <div style="font-size:1.65rem; font-weight:800; margin:0.15rem 0;"><span id="valCurWeight">0</span> <span style="font-size:0.95rem; font-weight:700;">kg</span></div>
                        <div style="font-size:0.78rem; color:var(--muted);">BMI: <span id="valBmiSmall">0</span></div>
                    </div>
                    <button type="button" id="btnUpdateWeight" class="btn-update-wt">+ Update Weight</button>
                </div>

                <div style="display:flex; justify-content:space-between; align-items:center; padding-top:0.85rem; font-size:0.82rem;">
                    <span style="color:var(--muted);">Goal Weight: <strong style="color:#fff;" id="valGoalWeight">0 kg</strong></span>
                    <span style="color:var(--muted);"><span id="lblGainLose">Weight to Gain</span>: <strong style="color:#fff;" id="valWeightDiff">0 kg</strong></span>
                </div>

                <div class="cal-box">
                    <div style="display:flex; justify-content:space-between; align-items:center; font-size:0.78rem;">
                        <span>📅 Target Date: <strong style="color:#fff;" id="lblTargetDate">--</strong></span>
                        <span style="color:var(--red); font-weight:800;" id="lblDaysLeft">0 days left</span>
                    </div>
                    <div class="cal-grid" id="targetCalGrid"></div>
                </div>
            </div>

            <!-- MOOD -->
            <div class="sec-header">
                <h2>Mood</h2>
                <span class="sec-link" id="lblMoodStatus">Select mood</span>
            </div>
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
                    <span class="ig-badge" style="width:18px; height:18px;">
                        <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.4"><rect x="2" y="2" width="20" height="20" rx="5" ry="5"></rect><path d="M16 11.37A4 4 0 1 1 12.63 8 4 4 0 0 1 16 11.37z"></path></svg>
                    </span>
                    Built by prksh.fitness
                </a>
            </div>
        </div>
    </main>

    <!-- ==================== 2. PROGRESS / HISTORY VIEW ==================== -->
    <section id="pageHistory" class="page">
        <div class="main-wrap">
            <div class="sec-header" style="margin-top:0.2rem;">
                <h2>Progress & History</h2>
                <span class="sec-link" id="btnResetAll" style="color:var(--red);">Reset All</span>
            </div>
            <p style="font-size:0.8rem; color:var(--muted); margin-bottom:1rem;">Everyday breakdown of your scanned and logged meals.</p>
            <div id="historyList"></div>
        </div>
    </section>

    <!-- ==================== 5-TAB BOTTOM NAVIGATION ==================== -->
    <nav class="bottom-bar">
        <a href="javascript:void(0)" class="tab-link active" id="navTracker">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"></path></svg>
            <span>Tracker</span>
        </a>
        <a href="javascript:void(0)" class="tab-link" id="navFasting">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><polyline points="12 6 12 12 16 14"></polyline></svg>
            <span>Fasting</span>
        </a>
        <div class="scan-fab" id="fabCamera">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"></path><circle cx="12" cy="13" r="4"></circle></svg>
        </div>
        <a href="javascript:void(0)" class="tab-link" id="navRecipes">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 8h1a4 4 0 0 1 0 8h-1"></path><path d="M2 8h16v9a4 4 0 0 1-4 4H6a4 4 0 0 1-4-4V8z"></path></svg>
            <span>Recipes</span>
        </a>
        <a href="javascript:void(0)" class="tab-link" id="navProgress">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><path d="M8 14s1.5 2 4 2 4-2 4-2"></path></svg>
            <span>Progress</span>
        </a>
    </nav>

    <!-- ==================== FOOD LOGGER BOTTOM SHEET ==================== -->
    <div class="overlay" id="foodOverlay">
        <div class="sheet">
            <div style="width:40px; height:4px; background:#3f3f46; border-radius:4px; margin:0 auto 1rem;"></div>
            <div class="search-bar">
                <span style="color:var(--muted);">🔍</span>
                <input type="text" id="foodSearch" placeholder="Search any food (e.g. Aloo Paratha, Whey)...">
                <button type="button" id="btnClearSearch" style="display:none; background:none; border:none; color:var(--muted); font-size:1.2rem; cursor:pointer;">&times;</button>
            </div>
            <div class="tabs-row">
                <div class="tab-opt active" data-tab="forYou">👍 For You</div>
                <div class="tab-opt" data-tab="history">History</div>
                <div class="tab-opt" data-tab="myFood">My Food</div>
                <div class="tab-opt" data-tab="quick">Quick Log</div>
            </div>
            <div class="quick-actions">
                <div class="qa-card" id="qaScan"><span>🍏</span><span>Scan food</span></div>
                <div class="qa-card" id="qaBarcode"><span>║▌║</span><span>Barcode</span></div>
                <div class="qa-card" id="qaSay"><span>🎙️</span><span>Say Food</span></div>
                <div class="qa-card" id="qaQuick"><span>⚡</span><span>Quick Log</span></div>
            </div>
            <div id="sheetListArea"></div>
        </div>
    </div>

    <!-- ==================== UNIVERSAL MODAL (SCANNER / COACH / WORKOUT) ==================== -->
    <div class="overlay" id="mainOverlay">
        <div class="sheet">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.85rem;">
                <h3 id="modalHeadTitle" style="font-size:1.1rem; font-weight:800;">PSH Diet</h3>
                <button type="button" id="btnCloseModal" style="background:none; border:none; color:#fff; font-size:1.6rem; cursor:pointer; padding:0 0.4rem;">&times;</button>
            </div>
            <div class="loader" id="modalSpinner"></div>
            <div id="modalContent"></div>
        </div>
    </div>

    <script>
        (function() {
            const TODAY = new Date().toISOString().split('T')[0];
            let activeDate = TODAY;
            let goalMode = 'bulk';

            let profile = JSON.parse(localStorage.getItem('pshdiet_profile')) || null;
            let historyData = JSON.parse(localStorage.getItem('pshdiet_history')) || {};
            let customFoods = JSON.parse(localStorage.getItem('pshdiet_custom_foods')) || [];
            let chatHistory = [];
            let visiblePresets = [];
            let pendingItems = [];

            const DEFAULT_FOODS = [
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
                if (!historyData[key]) {
                    historyData[key] = { burned: 0, waterCups: 0, meals: [], mood: '' };
                }
                if (!Array.isArray(historyData[key].meals)) {
                    historyData[key].meals = [];
                }
            }
            ensureDay(activeDate);

            function persist() {
                localStorage.setItem('pshdiet_profile', JSON.stringify(profile));
                localStorage.setItem('pshdiet_history', JSON.stringify(historyData));
                localStorage.setItem('pshdiet_custom_foods', JSON.stringify(customFoods));
            }

            function toast(msg) {
                const el = document.getElementById('toast');
                el.innerText = msg;
                el.classList.add('visible');
                setTimeout(() => el.classList.remove('visible'), 2300);
            }

            /* SPLASH SCREEN */
            window.addEventListener('load', () => {
                setTimeout(() => {
                    const sp = document.getElementById('splash');
                    if (sp) {
                        sp.classList.add('fade-out');
                        setTimeout(() => { sp.style.display = 'none'; }, 500);
                    }
                }, 850);
            });

            /* SLOW INTERNET DETECTOR */
            function updateNetStatus() {
                const bar = document.getElementById('slowNetBar');
                if (!navigator.onLine) {
                    bar.innerText = '📡 Offline — connect to internet to use AI Food Scanner & Coach.';
                    bar.style.display = 'block';
                    return;
                }
                const conn = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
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
                const timer = setTimeout(() => {
                    const bar = document.getElementById('slowNetBar');
                    bar.innerText = '⏳ Slow internet connection — still waiting for server response...';
                    bar.style.display = 'block';
                    if (onSlow) onSlow();
                }, 4500);

                try {
                    const res = await fetch(url, options);
                    clearTimeout(timer);
                    updateNetStatus();
                    return res;
                } catch (err) {
                    clearTimeout(timer);
                    updateNetStatus();
                    throw err;
                }
            }

            /* WEEK STRIP */
            function renderWeekBar() {
                const bar = document.getElementById('weekBar');
                const names = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
                const now = new Date();
                const sunday = new Date(now);
                sunday.setDate(now.getDate() - now.getDay());

                let html = '';
                for (let i = 0; i < 7; i++) {
                    const d = new Date(sunday);
                    d.setDate(sunday.getDate() + i);
                    const key = d.toISOString().split('T')[0];
                    html += `
                        <div class="day-item ${key === activeDate ? 'active' : ''}" data-date="${key}">
                            <span class="d-name">${names[d.getDay()]}</span>
                            <div class="d-num">${d.getDate()}</div>
                        </div>
                    `;
                }
                bar.innerHTML = html;
            }

            document.getElementById('weekBar').addEventListener('click', (e) => {
                const item = e.target.closest('.day-item');
                if (!item) return;
                activeDate = item.dataset.date;
                ensureDay(activeDate);
                renderWeekBar();
                renderDashboard();
            });

            /* ONBOARDING */
            function setModeUI(m) {
                goalMode = m;
                document.querySelectorAll('.mode-opt').forEach(el => {
                    el.classList.toggle('active', el.dataset.mode === m);
                });
            }

            document.querySelectorAll('.mode-opt').forEach(el => {
                el.addEventListener('click', () => setModeUI(el.dataset.mode));
            });

            function updateBmiPreview() {
                const h = Number(document.getElementById('inpHeight').value);
                const w = Number(document.getElementById('inpWeight').value);
                if (h > 80 && w > 20) {
                    const bmi = (w / ((h / 100) ** 2)).toFixed(1);
                    let st = 'Healthy Weight';
                    if (bmi < 18.5) st = 'Underweight';
                    else if (bmi >= 25 && bmi < 30) st = 'Overweight';
                    else if (bmi >= 30) st = 'Obese';
                    document.getElementById('bmiBox').style.display = 'block';
                    document.getElementById('bmiPreviewVal').innerText = bmi;
                    document.getElementById('bmiPreviewStatus').innerText = st;
                }
            }
            document.getElementById('inpHeight').addEventListener('input', updateBmiPreview);
            document.getElementById('inpWeight').addEventListener('input', updateBmiPreview);

            function openSetup(prefill) {
                const def = new Date();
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

            document.getElementById('btnSaveSetup').addEventListener('click', () => {
                const name = document.getElementById('inpName').value.trim() || 'Athlete';
                const h = Number(document.getElementById('inpHeight').value);
                const w = Number(document.getElementById('inpWeight').value);
                const gw = Number(document.getElementById('inpGoalWeight').value);
                const tDate = document.getElementById('inpTargetDate').value;

                if (!h || !w || !gw || !tDate) {
                    toast('Please fill all fields including target date');
                    return;
                }

                const bmi = Number((w / ((h / 100) ** 2)).toFixed(1));
                let cal = Math.round(w * 32);
                if (goalMode === 'bulk') cal += 450;
                else if (goalMode === 'cut') cal -= 450;

                const prot = Math.round(gw * 2.0);
                const fat = Math.round((cal * 0.25) / 9);
                const carb = Math.max(50, Math.round((cal - prot * 4 - fat * 9) / 4));

                profile = {
                    name, goalMode, height: h, weight: w, goalWeight: gw,
                    targetDate: tDate, bmi, goalCal: Math.max(1200, cal),
                    protGoal: prot, carbGoal: carb, fatGoal: fat
                };
                persist();
                document.getElementById('setupScreen').style.display = 'none';
                renderWeekBar();
                renderDashboard();
                toast(`Welcome ${name}! Plan ready.`);
            });

            /* TARGET CALENDAR */
            function renderCalendar() {
                if (!profile || !profile.targetDate) return;
                const target = new Date(profile.targetDate + 'T00:00:00');
                const now = new Date(TODAY + 'T00:00:00');
                const daysLeft = Math.max(0, Math.ceil((target - now) / 86400000));

                document.getElementById('lblTargetDate').innerText = target.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
                document.getElementById('lblDaysLeft').innerText = `${daysLeft} days left`;

                const y = target.getFullYear();
                const m = target.getMonth();
                const firstDay = new Date(y, m, 1).getDay();
                const totalDays = new Date(y, m + 1, 0).getDate();
                const goalDayNum = target.getDate();

                let html = ['S','M','T','W','T','F','S'].map(h => `<div class="cal-h">${h}</div>`).join('');
                for (let i = 0; i < firstDay; i++) html += `<div></div>`;
                for (let d = 1; d <= totalDays; d++) {
                    const ds = `${y}-${String(m+1).padStart(2,'0')}-${String(d).padStart(2,'0')}`;
                    let cls = 'cal-d';
                    if (d === goalDayNum) cls += ' goal-day';
                    else if (ds === TODAY) cls += ' today';
                    html += `<div class="${cls}">${d}</div>`;
                }
                document.getElementById('targetCalGrid').innerHTML = html;
            }

            /* MAIN DASHBOARD RENDER */
            function renderDashboard() {
                if (!profile) return;
                ensureDay(activeDate);
                const day = historyData[activeDate];

                document.getElementById('lblGreeting').innerText = `Hi, ${profile.name || 'Athlete'}`;
                document.getElementById('lblMode').innerText = (profile.goalMode || 'BULK').toUpperCase();
                document.getElementById('lblStreak').innerText = Object.keys(historyData).length;
                document.getElementById('lblMoodStatus').innerText = day.mood || 'Select mood';

                document.querySelectorAll('.mood-btn').forEach(b => {
                    b.classList.toggle('selected', b.dataset.mood === day.mood);
                });

                let eaten = 0, carb = 0, prot = 0, fat = 0;
                day.meals.forEach(m => {
                    const q = Number(m.qty) || 1;
                    const bCal = Number(m.baseCal ?? m.calories) || 0;
                    const bCarb = Number(m.baseCarb ?? m.carbs) || 0;
                    const bProt = Number(m.baseProt ?? m.protein) || 0;
                    const bFat = Number(m.baseFat ?? m.fats) || 0;
                    eaten += bCal * q;
                    carb += bCarb * q;
                    prot += bProt * q;
                    fat += bFat * q;
                });

                const totalBudget = profile.goalCal + day.burned;
                const remaining = Math.max(0, totalBudget - eaten);

                document.getElementById('valEaten').innerText = Math.round(eaten);
                document.getElementById('valBurned').innerText = day.burned;
                document.getElementById('valBurnedCard').innerText = day.burned;
                document.getElementById('valRemaining').innerText = Math.round(remaining);
                document.getElementById('valGoalCal').innerText = profile.goalCal;

                const ratio = Math.min(1, remaining / Math.max(1, totalBudget));
                document.getElementById('gaugeProgressPath').style.strokeDashoffset = (239 * (1 - ratio)).toFixed(1);

                document.getElementById('valCarb').innerText = Math.round(carb);
                document.getElementById('goalCarb').innerText = profile.carbGoal;
                document.getElementById('valProt').innerText = Math.round(prot);
                document.getElementById('goalProt').innerText = profile.protGoal;
                document.getElementById('valFat').innerText = Math.round(fat);
                document.getElementById('goalFat').innerText = profile.fatGoal;

                document.getElementById('barCarb').style.width = Math.min(100, (carb / profile.carbGoal) * 100) + '%';
                document.getElementById('barProt').style.width = Math.min(100, (prot / profile.protGoal) * 100) + '%';
                document.getElementById('barFat').style.width = Math.min(100, (fat / profile.fatGoal) * 100) + '%';

                const emptyCard = document.getElementById('emptyEatenCard');
                const filledCard = document.getElementById('filledEatenCard');
                const container = document.getElementById('mealsContainer');

                if (day.meals.length === 0) {
                    emptyCard.style.display = 'block';
                    filledCard.style.display = 'none';
                } else {
                    emptyCard.style.display = 'none';
                    filledCard.style.display = 'block';
                    container.innerHTML = day.meals.map((m, idx) => {
                        const q = Number(m.qty) || 1;
                        const bCal = Number(m.baseCal ?? m.calories) || 0;
                        const bProt = Number(m.baseProt ?? m.protein) || 0;
                        const bCarb = Number(m.baseCarb ?? m.carbs) || 0;
                        const bFat = Number(m.baseFat ?? m.fats) || 0;
                        return `
                            <div class="meal-item">
                                <div style="flex:1; min-width:0;">
                                    <div class="meal-title">${m.name}</div>
                                    <div class="meal-sub">P: ${Math.round(bProt*q*10)/10}g • C: ${Math.round(bCarb*q*10)/10}g • F: ${Math.round(bFat*q*10)/10}g</div>
                                    <div class="stepper-box">
                                        <button type="button" class="step-btn" data-action="dec" data-idx="${idx}">−</button>
                                        <span style="font-size:0.8rem; font-weight:800; min-width:34px; text-align:center;">${q}x</span>
                                        <button type="button" class="step-btn" data-action="inc" data-idx="${idx}">+</button>
                                    </div>
                                </div>
                                <div style="display:flex; align-items:center; gap:0.55rem; flex-shrink:0;">
                                    <strong style="color:var(--red); font-size:0.94rem;">${Math.round(bCal*q)} kcal</strong>
                                    <button type="button" class="remove-btn" data-action="del" data-idx="${idx}">&times;</button>
                                </div>
                            </div>
                        `;
                    }).join('');
                }

                document.getElementById('lblWorkoutText').innerText = `${day.burned} kcal burned`;
                document.getElementById('barBurn').style.width = Math.min(100, (day.burned / 400) * 100) + '%';

                document.getElementById('valWaterOz').innerText = day.waterCups * 8;
                let cupsHtml = '';
                for (let i = 0; i < 8; i++) {
                    cupsHtml += `<div class="cup ${i < day.waterCups ? 'active' : ''}" data-cup="${i+1}">${i === day.waterCups ? '+' : ''}</div>`;
                }
                document.getElementById('waterCupsBox').innerHTML = cupsHtml;

                document.getElementById('valCurWeight').innerText = profile.weight;
                document.getElementById('valGoalWeight').innerText = `${profile.goalWeight} kg`;
                document.getElementById('valBmiSmall').innerText = profile.bmi;
                const diff = Math.abs(profile.goalWeight - profile.weight).toFixed(1);
                document.getElementById('lblGainLose').innerText = profile.goalWeight >= profile.weight ? 'Weight to Gain' : 'Weight to Lose';
                document.getElementById('valWeightDiff').innerText = `${diff} kg`;

                renderCalendar();
            }

            /* EVENT DELEGATION FOR LOGGED MEALS (-, +, DELETE) */
            document.getElementById('mealsContainer').addEventListener('click', (e) => {
                const btn = e.target.closest('[data-action]');
                if (!btn) return;
                const idx = Number(btn.dataset.idx);
                const act = btn.dataset.action;
                const day = historyData[activeDate];
                const meal = day.meals[idx];
                if (!meal) return;

                if (act === 'del') {
                    day.meals.splice(idx, 1);
                    persist();
                    renderDashboard();
                    toast('Meal removed');
                    return;
                }

                if (meal.baseCal === undefined) {
                    const oldQ = Number(meal.qty) || 1;
                    meal.baseCal = (Number(meal.calories) || 0) / oldQ;
                    meal.baseProt = (Number(meal.protein) || 0) / oldQ;
                    meal.baseCarb = (Number(meal.carbs) || 0) / oldQ;
                    meal.baseFat = (Number(meal.fats) || 0) / oldQ;
                }

                const delta = act === 'inc' ? 0.5 : -0.5;
                const nextQty = Math.round(((Number(meal.qty) || 1) + delta) * 10) / 10;

                if (nextQty <= 0) {
                    day.meals.splice(idx, 1);
                    toast('Meal removed');
                } else {
                    meal.qty = nextQty;
                    meal.calories = Math.round(meal.baseCal * nextQty);
                    meal.protein = Math.round(meal.baseProt * nextQty * 10) / 10;
                    meal.carbs = Math.round(meal.baseCarb * nextQty * 10) / 10;
                    meal.fats = Math.round(meal.baseFat * nextQty * 10) / 10;
                    toast(`Updated to ${nextQty}x`);
                }
                persist();
                renderDashboard();
            });

            /* WATER & MOOD HANDLERS */
            document.getElementById('waterCupsBox').addEventListener('click', (e) => {
                const cup = e.target.closest('.cup');
                if (!cup) return;
                const n = Number(cup.dataset.cup);
                const day = historyData[activeDate];
                day.waterCups = (day.waterCups === n) ? n - 1 : n;
                persist();
                renderDashboard();
            });

            document.getElementById('btnFillWater').addEventListener('click', () => {
                historyData[activeDate].waterCups = 8;
                persist();
                renderDashboard();
                toast('64 fl oz water goal completed!');
            });

            document.getElementById('moodList').addEventListener('click', (e) => {
                const btn = e.target.closest('.mood-btn');
                if (!btn) return;
                historyData[activeDate].mood = btn.dataset.mood;
                persist();
                renderDashboard();
                toast('Mood: ' + btn.dataset.mood);
            });

            document.getElementById('btnLogMood').addEventListener('click', () => {
                toast(historyData[activeDate].mood ? `Saved: ${historyData[activeDate].mood}` : 'Tap an emoji above first');
            });

            /* PAGE NAVIGATION */
            function showPage(pageId, navId) {
                document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
                document.getElementById(pageId).classList.add('active');
                document.querySelectorAll('.tab-link').forEach(t => t.classList.remove('active'));
                if (navId) document.getElementById(navId).classList.add('active');
                if (pageId === 'pageHistory') renderHistoryView();
                window.scrollTo(0, 0);
            }

            document.getElementById('navTracker').addEventListener('click', () => showPage('pageTracker', 'navTracker'));
            document.getElementById('navProgress').addEventListener('click', () => showPage('pageHistory', 'navProgress'));
            document.getElementById('navRecipes').addEventListener('click', () => openFoodSheet('forYou'));
            document.getElementById('navFasting').addEventListener('click', openWorkoutSheet);
            document.getElementById('fabCamera').addEventListener('click', () => document.getElementById('camInput').click());

            ['btnModeBadge', 'btnEditGoal', 'btnUpdateWeight', 'btnWeightMore'].forEach(id => {
                document.getElementById(id).addEventListener('click', () => openSetup(profile));
            });

            /* FOOD SHEET */
            function openFoodSheet(tab = 'forYou') {
                document.getElementById('foodOverlay').style.display = 'flex';
                document.getElementById('foodSearch').value = '';
                document.getElementById('btnClearSearch').style.display = 'none';
                renderSheetTab(tab);
            }

            function closeFoodSheet() {
                document.getElementById('foodOverlay').style.display = 'none';
            }

            document.getElementById('foodOverlay').addEventListener('click', (e) => {
                if (e.target.id === 'foodOverlay') closeFoodSheet();
            });

            ['btnLogNow', 'btnLogAnother', 'btnEatenMore'].forEach(id => {
                document.getElementById(id).addEventListener('click', () => openFoodSheet('forYou'));
            });

            document.querySelectorAll('.tab-opt').forEach(t => {
                t.addEventListener('click', () => renderSheetTab(t.dataset.tab));
            });

            document.getElementById('qaScan').addEventListener('click', () => {
                closeFoodSheet();
                document.getElementById('camInput').click();
            });
            document.getElementById('qaBarcode').addEventListener('click', () => renderSheetTab('barcode'));
            document.getElementById('qaSay').addEventListener('click', () => renderSheetTab('sayFood'));
            document.getElementById('qaQuick').addEventListener('click', () => renderSheetTab('quick'));

            function renderSheetTab(tab) {
                document.querySelectorAll('.tab-opt').forEach(t => t.classList.toggle('active', t.dataset.tab === tab));
                const area = document.getElementById('sheetListArea');

                if (tab === 'forYou') {
                    drawPresetList([...customFoods, ...DEFAULT_FOODS]);
                } else if (tab === 'myFood') {
                    if (customFoods.length === 0) {
                        area.innerHTML = '<p style="text-align:center; color:var(--muted); font-size:0.84rem; padding:1rem 0;">No custom foods yet. Use Quick Log to add one.</p>';
                    } else {
                        drawPresetList(customFoods);
                    }
                } else if (tab === 'history') {
                    const past = [];
                    Object.values(historyData).forEach(d => (d.meals || []).forEach(m => {
                        past.push({
                            name: m.name,
                            calories: m.baseCal ?? m.calories,
                            protein: m.baseProt ?? m.protein,
                            carbs: m.baseCarb ?? m.carbs,
                            fats: m.baseFat ?? m.fats
                        });
                    }));
                    if (past.length === 0) {
                        area.innerHTML = '<p style="text-align:center; color:var(--muted); font-size:0.84rem; padding:1rem 0;">No meal history yet.</p>';
                    } else {
                        drawPresetList(past.slice(-12).reverse());
                    }
                } else if (tab === 'quick') {
                    area.innerHTML = `
                        <div style="background:var(--surface-2); border:1px solid var(--border); padding:1rem; border-radius:16px;">
                            <div style="font-weight:800; font-size:0.95rem; margin-bottom:0.8rem;">⚡ Quick Log Custom Food</div>
                            <input type="text" id="qlName" class="field-inp" placeholder="Food Name (e.g. 4 Egg Whites + Oats)" style="margin-bottom:0.6rem;">
                            <div style="display:grid; grid-template-columns:1fr 1fr; gap:0.6rem;">
                                <input type="number" id="qlCal" class="field-inp" placeholder="Calories (kcal)" style="margin-bottom:0.6rem;">
                                <input type="number" id="qlProt" class="field-inp" placeholder="Protein (g)" style="margin-bottom:0.6rem;">
                                <input type="number" id="qlCarb" class="field-inp" placeholder="Carbs (g)" style="margin-bottom:0.6rem;">
                                <input type="number" id="qlFat" class="field-inp" placeholder="Fats (g)" style="margin-bottom:0.6rem;">
                            </div>
                            <div style="display:flex; align-items:center; justify-content:space-between; margin-bottom:0.8rem;">
                                <span style="font-size:0.82rem; color:var(--muted); font-weight:600;">Quantity:</span>
                                <input type="number" id="qlQty" value="1" step="0.5" min="0.5" style="width:80px; background:var(--bg); border:1px solid var(--border); color:#fff; padding:0.45rem; border-radius:10px; text-align:center; font-weight:700;">
                            </div>
                            <button type="button" id="btnSubmitQuick" class="btn-primary">+ Add to Daily Log</button>
                        </div>
                    `;
                    document.getElementById('btnSubmitQuick').addEventListener('click', () => {
                        const name = document.getElementById('qlName').value.trim();
                        const cal = Number(document.getElementById('qlCal').value || 0);
                        const prot = Number(document.getElementById('qlProt').value || 0);
                        const carb = Number(document.getElementById('qlCarb').value || 0);
                        const fat = Number(document.getElementById('qlFat').value || 0);
                        const qty = Number(document.getElementById('qlQty').value || 1);
                        if (!name || cal <= 0) {
                            toast('Enter food name and calories');
                            return;
                        }
                        const item = { name, calories: cal, protein: prot, carbs: carb, fats: fat };
                        customFoods.unshift(item);
                        pushMeal(item, qty);
                        closeFoodSheet();
                    });
                } else if (tab === 'sayFood') {
                    area.innerHTML = `
                        <div style="background:var(--surface-2); border:1px solid var(--border); padding:1rem; border-radius:16px;">
                            <div style="font-weight:800; font-size:0.95rem; margin-bottom:0.3rem;">🎙️ Say or Type Your Meal</div>
                            <p style="font-size:0.78rem; color:var(--muted); margin-bottom:0.8rem;">Describe your meal and AI will separate each food item so you can customize quantities.</p>
                            <input type="text" id="sayInp" class="field-inp" placeholder="e.g. 2 paneer paratha with 1 cup curd" style="margin-bottom:0.7rem;">
                            <button type="button" id="btnRunSay" class="btn-primary">Calculate & Preview Items</button>
                        </div>
                    `;
                    document.getElementById('btnRunSay').addEventListener('click', () => {
                        const q = document.getElementById('sayInp').value.trim();
                        if (q) runTextFoodAI(q);
                    });
                } else if (tab === 'barcode') {
                    area.innerHTML = `
                        <div style="background:var(--surface-2); border:1px solid var(--border); padding:1rem; border-radius:16px; text-align:center;">
                            <div style="font-weight:800; font-size:0.95rem; margin-bottom:0.3rem;">║▌║ Scan Product / Nutrition Label</div>
                            <p style="font-size:0.78rem; color:var(--muted); margin-bottom:0.8rem;">Snap a photo of any packaged food or nutrition label to extract macros.</p>
                            <button type="button" id="btnOpenLabelCam" class="btn-primary">Open Camera Scanner</button>
                        </div>
                    `;
                    document.getElementById('btnOpenLabelCam').addEventListener('click', () => {
                        closeFoodSheet();
                        document.getElementById('camInput').click();
                    });
                }
            }

            function drawPresetList(list, query = '') {
                visiblePresets = list;
                const area = document.getElementById('sheetListArea');
                let html = '';

                if (query.trim().length > 0) {
                    html += `
                        <div class="preset-card" style="border-color:rgba(239,68,68,0.45); background:rgba(239,68,68,0.08);" id="aiSearchRow">
                            <div>
                                <div style="font-weight:800; font-size:0.88rem;">✦ Search AI for "${query}"</div>
                                <div style="font-size:0.74rem; color:var(--muted);">Get instant calories & macros</div>
                            </div>
                            <button type="button" class="add-circle" style="background:var(--red); color:#fff;">&rarr;</button>
                        </div>
                    `;
                }

                html += list.map((item, i) => `
                    <div class="preset-card" data-pidx="${i}">
                        <div style="flex:1; cursor:pointer;">
                            <div style="font-weight:700; font-size:0.88rem;">${item.name}</div>
                            <div style="font-size:0.74rem; color:var(--muted); margin-top:0.15rem;">
                                <span style="color:var(--red);">✔</span> ${item.calories} kcal • P: ${item.protein}g • C: ${item.carbs}g • F: ${item.fats}g
                            </div>
                        </div>
                        <button type="button" class="add-circle">+</button>
                    </div>
                `).join('');

                area.innerHTML = html;

                const aiRow = document.getElementById('aiSearchRow');
                if (aiRow) {
                    aiRow.addEventListener('click', () => runTextFoodAI(query));
                }
            }

            document.getElementById('sheetListArea').addEventListener('click', (e) => {
                const card = e.target.closest('[data-pidx]');
                if (!card) return;
                const item = visiblePresets[Number(card.dataset.pidx)];
                if (item) openMultiAdjuster([item]);
            });

            document.getElementById('foodSearch').addEventListener('input', (e) => {
                const q = e.target.value;
                document.getElementById('btnClearSearch').style.display = q.length > 0 ? 'block' : 'none';
                const all = [...customFoods, ...DEFAULT_FOODS];
                const filtered = all.filter(f => f.name.toLowerCase().includes(q.toLowerCase()));
                drawPresetList(filtered, q);
            });

            document.getElementById('btnClearSearch').addEventListener('click', () => {
                document.getElementById('foodSearch').value = '';
                document.getElementById('btnClearSearch').style.display = 'none';
                renderSheetTab('forYou');
            });

            function pushMeal(item, qty = 1, silent = false) {
                ensureDay(activeDate);
                const q = Number(qty) || 1;
                const bCal = Number(item.baseCal ?? item.calories) || 0;
                const bProt = Number(item.baseProt ?? item.protein) || 0;
                const bCarb = Number(item.baseCarb ?? item.carbs) || 0;
                const bFat = Number(item.baseFat ?? item.fats) || 0;

                historyData[activeDate].meals.push({
                    name: String(item.name || 'Meal'),
                    qty: q,
                    baseCal: bCal,
                    baseProt: bProt,
                    baseCarb: bCarb,
                    baseFat: bFat,
                    calories: Math.round(bCal * q),
                    protein: Math.round(bProt * q * 10) / 10,
                    carbs: Math.round(bCarb * q * 10) / 10,
                    fats: Math.round(bFat * q * 10) / 10
                });
                persist();
                renderDashboard();
                if (!silent) toast(`Logged ${q}x ${item.name}!`);
            }

            /* UNIVERSAL MODAL HELPERS */
            function openModal(title, showSpinner = false) {
                document.getElementById('mainOverlay').style.display = 'flex';
                document.getElementById('modalHeadTitle').innerText = title;
                document.getElementById('modalSpinner').style.display = showSpinner ? 'block' : 'none';
                document.getElementById('modalContent').innerHTML = '';
            }

            function closeModal() {
                document.getElementById('mainOverlay').style.display = 'none';
            }

            document.getElementById('btnCloseModal').addEventListener('click', closeModal);
            document.getElementById('mainOverlay').addEventListener('click', (e) => {
                if (e.target.id === 'mainOverlay') closeModal();
            });

            /* MULTI-ITEM ADJUSTER (FOR PHOTO SCAN & TEXT FOOD) */
            function openMultiAdjuster(items) {
                closeFoodSheet();
                pendingItems = items.map(it => ({
                    name: it.name,
                    calories: Number(it.calories || 0),
                    protein: Number(it.protein || 0),
                    carbs: Number(it.carbs || 0),
                    fats: Number(it.fats || 0),
                    qty: Number(it.qty || 1)
                }));
                openModal(pendingItems.length > 1 ? `Detected ${pendingItems.length} Items` : pendingItems[0].name, false);
                drawPendingItems();
            }

            function drawPendingItems() {
                let tCal = 0, tProt = 0, tCarb = 0, tFat = 0;

                const rows = pendingItems.map((it, idx) => {
                    const c = Math.round(it.calories * it.qty);
                    const p = Math.round(it.protein * it.qty * 10) / 10;
                    const cb = Math.round(it.carbs * it.qty * 10) / 10;
                    const f = Math.round(it.fats * it.qty * 10) / 10;
                    tCal += c; tProt += p; tCarb += cb; tFat += f;

                    return `
                        <div style="background:var(--surface-2); border:1px solid var(--border); border-radius:14px; padding:0.85rem; margin-bottom:0.65rem;">
                            <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:0.5rem;">
                                <div>
                                    <div style="font-weight:800; font-size:0.92rem;">${it.name}</div>
                                    <div style="font-size:0.74rem; color:var(--muted); margin-top:0.15rem;">
                                        <strong style="color:var(--red);">${c} kcal</strong> • P: ${p}g • C: ${cb}g • F: ${f}g
                                    </div>
                                </div>
                                <div class="stepper-box" style="margin-top:0;">
                                    <button type="button" class="step-btn" data-pact="dec" data-pidx="${idx}">−</button>
                                    <span style="font-size:0.82rem; font-weight:800; min-width:34px; text-align:center;">${it.qty}x</span>
                                    <button type="button" class="step-btn" data-pact="inc" data-pidx="${idx}">+</button>
                                </div>
                            </div>
                        </div>
                    `;
                }).join('');

                const body = document.getElementById('modalContent');
                body.innerHTML = `
                    <p style="font-size:0.78rem; color:var(--muted); margin-bottom:0.75rem;">Adjust each food quantity separately before logging:</p>
                    <div id="pendingListWrap">${rows}</div>
                    <div style="display:grid; grid-template-columns:repeat(4,1fr); gap:0.5rem; text-align:center; background:#18181d; border:1px solid rgba(239,68,68,0.3); padding:0.75rem; border-radius:12px; margin:0.85rem 0 1rem;">
                        <div><div style="font-size:0.68rem; color:var(--muted);">Total Cal</div><strong>${Math.round(tCal)}</strong></div>
                        <div><div style="font-size:0.68rem; color:var(--muted);">Protein</div><strong style="color:var(--red);">${Math.round(tProt*10)/10}g</strong></div>
                        <div><div style="font-size:0.68rem; color:var(--muted);">Carbs</div><strong>${Math.round(tCarb*10)/10}g</strong></div>
                        <div><div style="font-size:0.68rem; color:var(--muted);">Fats</div><strong>${Math.round(tFat*10)/10}g</strong></div>
                    </div>
                    <button type="button" id="btnConfirmPending" class="btn-primary">+ Log ${pendingItems.length} Item${pendingItems.length > 1 ? 's' : ''} (${Math.round(tCal)} kcal)</button>
                `;

                document.getElementById('pendingListWrap').addEventListener('click', (e) => {
                    const btn = e.target.closest('[data-pact]');
                    if (!btn) return;
                    const idx = Number(btn.dataset.pidx);
                    const delta = btn.dataset.pact === 'inc' ? 0.5 : -0.5;
                    const next = Math.round((pendingItems[idx].qty + delta) * 10) / 10;
                    if (next <= 0) {
                        pendingItems.splice(idx, 1);
                        if (pendingItems.length === 0) { closeModal(); return; }
                    } else {
                        pendingItems[idx].qty = next;
                    }
                    drawPendingItems();
                });

                document.getElementById('btnConfirmPending').addEventListener('click', () => {
                    pendingItems.forEach(it => pushMeal(it, it.qty, true));
                    toast(`Logged ${pendingItems.length} item${pendingItems.length > 1 ? 's' : ''}!`);
                    closeModal();
                });
            }

            /* AI TEXT FOOD PARSER */
            async function runTextFoodAI(text) {
                closeFoodSheet();
                openModal(`Searching "${text}"...`, true);
                try {
                    const res = await safeFetch('/parse_text_food', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ text })
                    }, () => {
                        document.getElementById('modalContent').innerHTML = '<p style="text-align:center; font-size:0.8rem; color:#fca5a5;">Slow internet connection — still searching...</p>';
                    });
                    const data = await res.json();
                    document.getElementById('modalSpinner').style.display = 'none';
                    if (data.error) {
                        document.getElementById('modalContent').innerHTML = `<p style="color:var(--red);">${data.error}</p>`;
                        return;
                    }
                    openMultiAdjuster(data.items || [data]);
                } catch (err) {
                    document.getElementById('modalSpinner').style.display = 'none';
                    document.getElementById('modalContent').innerHTML = '<p style="color:var(--red);">Slow or offline internet connection. Please check your signal and retry.</p>';
                }
            }

            /* AI PHOTO SCANNER */
            document.getElementById('camInput').addEventListener('change', (e) => {
                const file = e.target.files[0];
                if (!file) return;

                openModal('Scanning Plate...', true);
                const img = new Image();
                img.onload = function() {
                    const canvas = document.createElement('canvas');
                    const maxW = 800;
                    const scale = Math.min(1, maxW / img.width);
                    canvas.width = img.width * scale;
                    canvas.height = img.height * scale;
                    canvas.getContext('2d').drawImage(img, 0, 0, canvas.width, canvas.height);
                    const dataUrl = canvas.toDataURL('image/jpeg', 0.8);

                    safeFetch('/scan_food', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ image: dataUrl })
                    }, () => {
                        document.getElementById('modalContent').innerHTML = '<p style="text-align:center; font-size:0.82rem; color:#fca5a5;">⚠️ Slow internet connection — analyzing photo, please wait...</p>';
                    })
                    .then(async res => {
                        const raw = await res.text();
                        document.getElementById('modalSpinner').style.display = 'none';
                        try {
                            const data = JSON.parse(raw);
                            if (data.error) {
                                document.getElementById('modalContent').innerHTML = `<p style="color:var(--red); font-size:0.85rem;">${data.error}</p>`;
                                return;
                            }
                            openMultiAdjuster(data.items || [data]);
                        } catch (pe) {
                            document.getElementById('modalContent').innerHTML = `<p style="color:var(--red); font-size:0.85rem;">Server error (${res.status})</p>`;
                        }
                    })
                    .catch(() => {
                        document.getElementById('modalSpinner').style.display = 'none';
                        document.getElementById('modalContent').innerHTML = '<p style="color:var(--red); font-size:0.85rem;">⚠️ Slow or offline internet connection. Check your signal and try again.</p>';
                    });
                };
                img.src = URL.createObjectURL(file);
                e.target.value = '';
            });

            /* WORKOUT SHEET */
            function openWorkoutSheet() {
                openModal('🔥 Log Burned Calories', false);
                document.getElementById('modalContent').innerHTML = `
                    <label class="field-lbl">Workout / Activity Name</label>
                    <input type="text" id="inpWkName" class="field-inp" placeholder="e.g. 60 min Powerlifting / Walk">
                    <label class="field-lbl">Calories Burned (kcal)</label>
                    <input type="number" id="inpWkCal" class="field-inp" placeholder="e.g. 300">
                    <button type="button" id="btnSaveWk" class="btn-primary">+ Add Burned Calories</button>
                `;
                document.getElementById('btnSaveWk').addEventListener('click', () => {
                    const kcal = Number(document.getElementById('inpWkCal').value || 0);
                    if (kcal > 0) {
                        historyData[activeDate].burned += kcal;
                        persist();
                        renderDashboard();
                        closeModal();
                        toast(`+${kcal} kcal burned added!`);
                    }
                });
            }
            document.getElementById('btnAddWorkout').addEventListener('click', openWorkoutSheet);
            document.getElementById('btnBurnMore').addEventListener('click', openWorkoutSheet);

            /* HISTORY VIEW */
            function renderHistoryView() {
                const list = document.getElementById('historyList');
                const keys = Object.keys(historyData).sort().reverse();
                list.innerHTML = keys.map(date => {
                    const d = historyData[date];
                    const cal = d.meals.reduce((s, m) => s + (Number(m.calories) || 0), 0);
                    const p = Math.round(d.meals.reduce((s, m) => s + (Number(m.protein) || 0), 0) * 10) / 10;
                    const c = Math.round(d.meals.reduce((s, m) => s + (Number(m.carbs) || 0), 0) * 10) / 10;
                    const f = Math.round(d.meals.reduce((s, m) => s + (Number(m.fats) || 0), 0) * 10) / 10;

                    return `
                        <div class="panel">
                            <div style="display:flex; justify-content:space-between; align-items:center; padding-bottom:0.5rem; margin-bottom:0.6rem; border-bottom:1px solid var(--border);">
                                <strong>${date === TODAY ? 'Today (' + date + ')' : date}</strong>
                                <strong style="color:var(--red);">${cal} kcal</strong>
                            </div>
                            <div style="display:flex; justify-content:space-between; font-size:0.8rem; color:var(--muted); margin-bottom:0.6rem;">
                                <span>Protein: <strong style="color:#fff;">${p}g</strong></span>
                                <span>Carbs: <strong style="color:#fff;">${c}g</strong></span>
                                <span>Fats: <strong style="color:#fff;">${f}g</strong></span>
                            </div>
                            ${d.meals.length === 0 ? '<div style="font-size:0.78rem; color:var(--muted);">No meals logged</div>' :
                              d.meals.map(m => `<div style="font-size:0.82rem; padding:0.25rem 0;">• ${m.qty || 1}x ${m.name} (${m.calories} kcal, ${m.protein}g P)</div>`).join('')}
                        </div>
                    `;
                }).join('');
            }

            document.getElementById('btnResetAll').addEventListener('click', () => {
                historyData = {};
                ensureDay(TODAY);
                activeDate = TODAY;
                persist();
                renderWeekBar();
                renderDashboard();
                renderHistoryView();
                toast('All history reset to 0');
            });

            /* AI COACH CHAT */
            function formatReply(txt) {
                return txt
                    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
                    .replace(/###\s*(.+)/g, '<div style="font-weight:800; color:var(--red); margin:0.55rem 0 0.25rem;">$1</div>')
                    .replace(/\*\*(.+?)\*\*/g, '<strong style="color:#fff;">$1</strong>')
                    .replace(/^\*\s+(.+)/gm, '<div style="padding-left:0.75rem; margin:0.2rem 0;">• $1</div>')
                    .replace(/\n/g, '<br>');
            }

            function drawChat() {
                const box = document.getElementById('chatStream');
                if (!box) return;
                box.innerHTML = chatHistory.map(m => {
                    if (m.role === 'user') return `<div class="msg-user">${m.text}</div>`;
                    if (m.role === 'typing') return `<div class="msg-ai">Thinking...</div>`;
                    return `<div class="msg-ai">${formatReply(m.text)}</div>`;
                }).join('');
                box.scrollTop = box.scrollHeight;
            }

            async function sendChat(msgText) {
                const inp = document.getElementById('coachInp');
                const q = (msgText || inp.value).trim();
                if (!q) return;
                inp.value = '';

                chatHistory.push({ role: 'user', text: q });
                chatHistory.push({ role: 'typing', text: '' });
                drawChat();

                try {
                    const res = await safeFetch('/coach_chat', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            message: q,
                            profile: profile,
                            todayMeals: historyData[activeDate].meals
                        })
                    }, () => {
                        chatHistory = chatHistory.filter(m => m.role !== 'typing');
                        chatHistory.push({ role: 'ai', text: '⚠️ *Slow internet connection — still generating your reply...*' });
                        drawChat();
                    });
                    const data = await res.json();
                    chatHistory = chatHistory.filter(m => m.role !== 'typing' && !m.text.includes('Slow internet connection'));
                    chatHistory.push({ role: 'ai', text: data.reply });
                    drawChat();
                } catch (err) {
                    chatHistory = chatHistory.filter(m => m.role !== 'typing');
                    chatHistory.push({ role: 'ai', text: '⚠️ **Slow or offline internet connection.** Please check your network and retry.' });
                    drawChat();
                }
            }

            document.getElementById('btnOpenCoach').addEventListener('click', () => {
                openModal('✦ PSH Diet AI Coach', false);
                if (chatHistory.length === 0) {
                    const nm = profile ? profile.name : 'Athlete';
                    const md = profile ? (profile.goalMode || 'bulk').toUpperCase() : 'BULK';
                    const cl = profile ? profile.goalCal : 0;
                    chatHistory.push({
                        role: 'ai',
                        text: `Hey **${nm}**! Your **${md}** target is **${cl} kcal/day**. Ask me what to eat next to hit your remaining protein and calories.`
                    });
                }

                document.getElementById('modalContent').innerHTML = `
                    <div class="coach-banner">
                        <div class="coach-icon">✦</div>
                        <div>
                            <div style="font-weight:800; font-size:0.92rem;">PSH AI Nutritionist</div>
                            <div style="font-size:0.74rem; color:var(--red);">● Online • Synced with today's macros</div>
                        </div>
                    </div>
                    <div class="chat-box" id="chatStream"></div>
                    <div class="chips-scroll" id="coachChips">
                        <button type="button" class="chip-btn" data-q="How am I doing on my macros today?">📊 Check my macros</button>
                        <button type="button" class="chip-btn" data-q="Suggest a high-protein meal for my remaining calories">🍗 High-protein meal</button>
                        <button type="button" class="chip-btn" data-q="Am I on track for my goal weight date?">📅 Goal weight pace</button>
                    </div>
                    <div style="display:flex; gap:0.5rem;">
                        <input type="text" id="coachInp" placeholder="Ask your AI Coach..." style="flex:1; background:var(--bg); border:1px solid var(--border); color:#fff; padding:0.78rem 1rem; border-radius:999px; outline:none; font-size:0.88rem;">
                        <button type="button" id="btnSendCoach" style="background:var(--red); color:#fff; border:none; padding:0 1.2rem; border-radius:999px; font-weight:800; cursor:pointer;">Send</button>
                    </div>
                `;
                drawChat();

                document.getElementById('coachChips').addEventListener('click', (e) => {
                    const c = e.target.closest('[data-q]');
                    if (c) sendChat(c.dataset.q);
                });
                document.getElementById('btnSendCoach').addEventListener('click', () => sendChat());
                document.getElementById('coachInp').addEventListener('keydown', (e) => {
                    if (e.key === 'Enter') sendChat();
                });
            });

            /* INIT */
            if ('serviceWorker' in navigator) {
                navigator.serviceWorker.register('/sw.js');
            }

            if (!profile || !profile.name) {
                openSetup(profile);
            } else {
                renderWeekBar();
                renderDashboard();
            }
        })();
    </script>
</body>
</html>'''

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
    js = """
    self.addEventListener('install', () => self.skipWaiting());
    self.addEventListener('activate', (e) => e.waitUntil(clients.claim()));
    self.addEventListener('fetch', (event) => {});
    """
    return js, 200, {'Content-Type': 'application/javascript'}

@app.route('/scan_food', methods=['POST'])
def scan_food():
    try:
        data = request.json
        image_data = data['image'].split(',')[1]
        img_bytes = base64.b64decode(image_data)
        img = Image.open(BytesIO(img_bytes))

        prompt = (
            'Analyze this food or nutrition label image carefully. Identify EVERY distinct food item visible on the plate or package separately. '
            'For each item, estimate nutrition for 1 standard unit/serving and set "qty" to how many units are visible (e.g., if 2 rotis are visible, set name="Whole Wheat Roti", qty=2, and calories/macros for 1 roti). '
            'Respond ONLY with valid JSON (no markdown backticks) in this exact format: '
            '{"items": [{"name": "Item 1", "qty": 1, "calories": 200, "protein": 10, "carbs": 25, "fats": 6}]}'
        )
        response = get_client().models.generate_content(
            model='gemini-2.5-flash',
            contents=[img, prompt]
        )
        raw_text = response.text.strip().replace('```json', '').replace('```', '').strip()
        return jsonify(json.loads(raw_text))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/parse_text_food', methods=['POST'])
def parse_text_food():
    try:
        data = request.json
        text = data.get('text', '')
        prompt = (
            f'Parse this meal description into separate distinct food items: "{text}". '
            'For each item, provide calories and macros for 1 standard unit and set "qty" to the requested quantity. '
            'Respond ONLY with valid JSON (no markdown backticks): '
            '{"items": [{"name": "Item 1", "qty": 1, "calories": 200, "protein": 10, "carbs": 25, "fats": 6}]}'
        )
        response = get_client().models.generate_content(
            model='gemini-2.5-flash',
            contents=prompt
        )
        raw_text = response.text.strip().replace('```json', '').replace('```', '').strip()
        return jsonify(json.loads(raw_text))
    except Exception as e:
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
        response = get_client().models.generate_content(
            model='gemini-2.5-flash',
            contents=prompt
        )
        return jsonify({"reply": response.text})
    except Exception as e:
        return jsonify({"reply": f"Error: {str(e)}"})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
