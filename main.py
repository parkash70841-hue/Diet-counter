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
            bord;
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
            border-radiu
            justify-content: space-between;
            align-items: center;
            margin: 1.1rem 0 0.65rem;
        }
        .sec-title {
            font-size: 1.18rem;
            font-weight: 800;
            letter-spacing: -0.2px;
        }
        .sec-more {
            font-size: 0.82rem;
            color: var(--text-muted);
            font-weight: 600;
            cursor: pointer;
        }
        .card {
            background: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 20px;
            padding: 1.25rem;
            margin-bottom: 0.85rem;
            width: 100%;
        }

        /* Budget Gauge */
        .budget-row {
            display: grid;
            grid-template-columns: 74px 1fr 74px;
            align-items: center;
            text-align: center;
            gap: 0.25rem;
        }
        .side-stat-val {
            font-size: 1.35rem;
            font-weight: 800;
            margin: 0.2rem 0;
        }
        .gauge-wrap {
            position: relative;
            width: 186px;
            height: 106px;
            margin: 0 auto;
            overflow: hidden;
        }
        .gauge-arc {
            width: 186px;
            height: 186px;
            border-radius: 50%;
            border: 13px solid #27272a;
            border-top-color: var(--accent-red);
            border-left-color: var(--accent-red);
            transform: rotate(45deg);
        }
        .gauge-center {
            position: absolute;
            bottom: 2px;
            left: 0;
            width: 100%;
            text-align: center;
        }
        .goal-pill {
            background: var(--card-inner);
            border: 1px solid var(--border);
            color: #fff;
            padding: 0.45rem 1.05rem;
            border-radius: 22px;
            font-size: 0.8rem;
            font-weight: 700;
            display: inline-block;
            margin: 0.75rem auto 1.1rem;
            cursor: pointer;
        }

        /* Macros */
        .macro-row {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 0.75rem;
            border-top: 1px solid var(--border);
            padding-top: 1rem;
            text-align: left;
        }
        .m-title { font-size: 0.78rem; color: var(--text-muted); margin-bottom: 0.22rem; }
        .m-nums { font-size: 0.86rem; font-weight: 800; margin-bottom: 0.38rem; }
        .m-bar { height: 5px; background: #27272a; border-radius: 5px; overflow: hidden; }
        .m-fill { height: 100%; width: 0%; transition: width 0.35s ease; }

        /* EATEN HERO CARD (1:1 APPEDiet WAVE CARD IN BLACK & RED) */
        .eaten-hero-card {
            background: linear-gradient(180deg, #b91c1c 0%, #450a0a 100%);
            border: 1px solid rgba(239, 68, 68, 0.45);
            border-radius: 22px;
            padding: 1.45rem 1.2rem;
            text-align: center;
            margin-bottom: 0.85rem;
            position: relative;
            overflow: hidden;
        }
        .eaten-hero-card::after {
            content: '';
            position: absolute;
            bottom: 0;
            left: -10%;
            width: 120%;
            height: 52%;
            background: rgba(9, 9, 11, 0.35);
            border-radius: 50% 50% 0 0;
            pointer-events: none;
        }
        .log-now-btn {
            position: relative;
            z-index: 2;
            background: #09090b;
            color: #fff;
            border: 1px solid rgba(255,255,255,0.12);
            width: 82%;
            max-width: 260px;
            padding: 0.88rem 1.2rem;
            border-radius: 30px;
            font-size: 0.96rem;
            font-weight: 800;
            cursor: pointer;
            box-shadow: 0 8px 20px rgba(0,0,0,0.45);
        }

        /* WIDE PILL BUTTONS (+ Add Workout / + Log Feeling) */
        .workout-wide-btn {
            width: 100%;
            background: rgba(239, 68, 68, 0.14);
            border: 1px solid rgba(239, 68, 68, 0.35);
            color: var(--accent-red);
            padding: 0.82rem;
            border-radius: 24px;
            font-size: 0.88rem;
            font-weight: 800;
            cursor: pointer;
            margin-top: 0.9rem;
        }

        /* WATER GLASSES */
        .cups-grid {
            display: grid;
            grid-template-columns: repeat(8, 1fr);
            gap: 0.4rem;
            margin: 1rem 0 0.8rem;
        }
        .water-cup {
            height: 42px;
            background: #e4e4e7;
            border-radius: 3px 3px 8px 8px;
            display: flex;
            align-items: center;
            justify-content: center;
            color: var(--accent-red);
            font-weight: 900;
            font-size: 1rem;
            cursor: pointer;
        }
        .water-cup.filled {
            background: var(--accent-red);
            color: #fff;
        }

        /* WEIGHT CARD & + Update Weight PILL */
        .update-weight-pill {
            background: rgba(239, 68, 68, 0.16);
            border: 1px solid rgba(239, 68, 68, 0.4);
            color: var(--accent-red);
            padding: 0.58rem 1rem;
            border-radius: 22px;
            font-size: 0.84rem;
            font-weight: 800;
            cursor: pointer;
            white-space: nowrap;
        }

        /* Transformation Mini Calendar */
        .cal-timeline-box {
            background: var(--card-inner);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 0.9rem;
            margin-top: 0.9rem;
        }
        .mini-cal-grid {
            display: grid;
            grid-template-columns: repeat(7, 1fr);
            gap: 0.25rem;
            margin-top: 0.65rem;
            text-align: center;
        }
        .mc-head { font-size: 0.65rem; color: var(--text-muted); font-weight: 700; }
        .mc-day {
            font-size: 0.72rem;
            padding: 0.32rem 0;
            border-radius: 7px;
            background: rgba(255,255,255,0.03);
            color: var(--text-muted);
            font-weight: 600;
        }
        .mc-day.today { border: 1px solid #fff; color: #fff; font-weight: 800; }
        .mc-day.target { background: var(--accent-red); color: #fff; font-weight: 900; }

        /* MOOD CARD (1:1 APPEDiet BOTTOM SECTION) */
        .mood-row {
            display: flex;
            justify-content: center;
            gap: 0.85rem;
            margin: 0.4rem 0 0.85rem;
        }
        .mood-face {
            width: 48px;
            height: 48px;
            border-radius: 16px;
            background: var(--card-inner);
            border: 1px solid var(--border);
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 1.5rem;
            cursor: pointer;
            transition: transform 0.15s, border-color 0.2s;
        }
        .mood-face.selected {
            border-color: var(--accent-red);
            background: rgba(239,68,68,0.18);
            transform: scale(1.1);
        }

        /* Buttons & Meal Rows */
        .btn-3d {
            background: var(--accent-red);
            color: #fff;
            border: none;
            width: 100%;
            padding: 0.9rem;
            border-radius: 14px;
            font-size: 0.95rem;
            font-weight: 800;
            cursor: pointer;
            box-shadow: 0 4px 0 var(--accent-red-dark);
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 0.5rem;
        }
        .btn-3d:active { transform: translateY(3px); box-shadow: 0 1px 0 var(--accent-red-dark); }

        .meal-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 0.6rem;
            padding: 0.85rem 0;
            border-bottom: 1px solid var(--border);
        }
        .meal-row:last-child { border-bottom: none; }
        .qty-stepper {
            display: inline-flex;
            align-items: center;
            gap: 0.55rem;
            background: var(--card-inner);
            border: 1px solid var(--border);
            border-radius: 22px;
            padding: 0.25rem 0.55rem;
            margin-top: 0.4rem;
        }
        .qty-step-btn {
            width: 28px;
            height: 28px;
            border-radius: 50%;
            border: none;
            background: #27272a;
            color: #fff;
            font-weight: 900;
            font-size: 1rem;
            cursor: pointer;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .qty-step-btn:active { background: var(--accent-red); }
        .del-meal-btn {
            width: 32px;
            height: 32px;
            border-radius: 50%;
            background: rgba(239,68,68,0.12);
            border: 1px solid rgba(239,68,68,0.25);
            color: var(--accent-red);
            font-size: 1.15rem;
            font-weight: 800;
            cursor: pointer;
            display: flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
        }

        /* Views */
        .view-section { display: none; }
        .view-section.active { display: block; }

        /* 5-TAB BOTTOM NAVIGATION BAR (1:1 APPEDiet LAYOUT) */
        .bottom-nav {
            position: fixed;
            bottom: 0;
            left: 0;
            right: 0;
            width: 100%;
            height: 68px;
            background: #0d0d10;
            border-top: 1px solid var(--border);
            display: flex;
            justify-content: space-around;
            align-items: center;
            z-index: 90;
        }
        .nav-btn {
            display: flex;
            flex-direction: column;
            align-items: center;
            geaders */
        .container {
            padding: 0.3rem 5%;
            max-width: 540px;
            margin: 0 auto;
            width: 100%;
        }
        .sec-head {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin: 1rem 0 0.6rem;
        }
        .sec-title {
            font-size: 1.12rem;
            font-weight: 800;
            letter-spacing: -0.2px;
        }
        .sec-more {
            font-size: 0.8rem;
            color: var(--text-muted);
            font-weight: 600;
            cursor: pointer;
        }
        .card {
            background: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 20px;
            padding: 1.2rem;
            margin-bottom: 0.85rem;
            width: 100%;
        }

        /* Budget Gauge (ALIGNED 3-COLUMN ROW) */
        .budget-row {
            display: grid;
            grid-template-columns: 72px 1fr 72px;
            align-items: center;
            text-align: center;
            gap: 0.25rem;
        }
        .side-stat-val {
            font-size: 1.3rem;
            font-weight: 800;
            margin: 0.2rem 0;
        }
        .gauge-wrap {
            position: relative;
            width: 184px;
            height: 104px;
            margin: 0 auto;
            overflow: hidden;
        }
        .gauge-arc {
            width: 184px;
            height: 184px;
            border-radius: 50%;
            border: 13px solid #27272a;
            border-top-color: var(--accent-red);
            border-left-color: var(--accent-red);
            transform: rotate(45deg);
        }
        .gauge-center {
            position: absolute;
            bottom: 2px;
            left: 0;
            width: 100%;
            text-align: center;
        }
        .goal-pill {
            background: var(--card-inner);
            border: 1px solid var(--border);
            color: #fff;
            padding: 0.42rem 1rem;
            border-radius: 22px;
            font-size: 0.8rem;
            font-weight: 700;
            display: inline-block;
            margin: 0.75rem auto 1.05rem;
            cursor: pointer;
        }

        /* Macros */
        .macro-row {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 0.75rem;
            border-top: 1px solid var(--border);
            padding-top: 0.95rem;
            text-align: left;
        }
        .m-title { font-size: 0.76rem; color: var(--text-muted); margin-bottom: 0.2rem; }
        .m-nums { font-size: 0.84rem; font-weight: 800; margin-bottom: 0.35rem; }
        .m-bar { height: 5px; background: #27272a; border-radius: 5px; overflow: hidden; }
        .m-fill { height: 100%; width: 0%; transition: width 0.35s ease; }

        /* EATEN HERO CARD */
        .eaten-hero-card {
            background: linear-gradient(180deg, #b91c1c 0%, #450a0a 100%);
            border: 1px solid rgba(239, 68, 68, 0.45);
            border-radius: 22px;
            padding: 1.4rem 1.2rem;
            text-align: center;
            margin-bottom: 0.85rem;
            position: relative;
            overflow: hidden;
        }
        .eaten-hero-card::after {
            content: '';
            position: absolute;
            bottom: 0;
            left: -10%;
            width: 120%;
            height: 52%;
            background: rgba(9, 9, 11, 0.35);
            border-radius: 50% 50% 0 0;
            pointer-events: none;
        }
        .log-now-btn {
            position: relative;
            z-index: 2;
            background: #09090b;
            color: #fff;
            border: 1px solid rgba(255,255,255,0.12);
            width: 82%;
            max-width: 260px;
            padding: 0.85rem 1.2rem;
            border-radius: 30px;
            font-size: 0.95rem;
            font-weight: 800;
            cursor: pointer;
            box-shadow: 0 8px 20px rgba(0,0,0,0.45);
        }

        /* BURNED WORKOUT BUTTON */
        .workout-wide-btn {
            width: 100%;
            background: rgba(239, 68, 68, 0.14);
            border: 1px solid rgba(239, 68, 68, 0.35);
            color: var(--accent-red);
            padding: 0.8rem;
            border-radius: 24px;
            font-size: 0.88rem;
            font-weight: 800;
            cursor: pointer;
            margin-top: 0.85rem;
        }

        /* WATER GLASSES */
        .cups-grid {
            display: grid;
            grid-template-columns: repeat(8, 1fr);
            gap: 0.4rem;
            margin: 1rem 0 0.8rem;
        }
        .water-cup {
            height: 40px;
            background: #e4e4e7;
            border-radius: 3px 3px 8px 8px;
            display: flex;
            align-items: center;
            justify-content: center;
            color: var(--accent-red);
            font-weight: 900;
            font-size: 1rem;
            cursor: pointer;
        }
        .water-cup.filled {
            background: var(--accent-red);
            color: #fff;
        }

        /* WEIGHT CARD & + Update Weight PILL */
        .update-weight-pill {
            background: rgba(239, 68, 68, 0.16);
            border: 1px solid rgba(239, 68, 68, 0.4);
            color: var(--accent-red);
            padding: 0.55rem 0.95rem;
            border-radius: 22px;
            font-size: 0.82rem;
            font-weight: 800;
            cursor: pointer;
            white-space: nowrap;
        }

        /* Transformation Mini Calendar */
        .cal-timeline-box {
            background: var(--card-inner);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 0.9rem;
            margin-top: 0.9rem;
        }
        .mini-cal-grid {
            display: grid;
            grid-template-columns: repeat(7, 1fr);
            gap: 0.25rem;
            margin-top: 0.65rem;
            text-align: center;
        }
        .mc-head { font-size: 0.65rem; color: var(--text-muted); font-weight: 700; }
        .mc-day {
            font-size: 0.72rem;
            padding: 0.32rem 0;
            border-radius: 7px;
            background: rgba(255,255,255,0.03);
            color: var(--text-muted);
            font-weight: 600;
        }
        .mc-day.today { border: 1px solid #fff; color: #fff; font-weight: 800; }
        .mc-day.target { background: var(--accent-red); color: #fff; font-weight: 900; }

        /* Buttons & Meal Rows */
        .btn-3d {
            background: var(--accent-red);
            color: #fff;
            border: none;
            width: 100%;
            padding: 0.9rem;
            border-radius: 14px;
            font-size: 0.95rem;
            font-weight: 800;
            cursor: pointer;
            box-shadow: 0 4px 0 var(--accent-red-dark);
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 0.5rem;
        }
        .btn-3d:active { transform: translateY(3px); box-shadow: 0 1px 0 var(--accent-red-dark); }

        .meal-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 0.6rem;
            padding: 0.85rem 0;
            border-bottom: 1px solid var(--border);
        }
        .meal-row:last-child { border-bottom: none; }
        .qty-stepper {
            display: inline-flex;
            align-items: center;
            gap: 0.55rem;
            background: var(--card-inner);
            border: 1px solid var(--border);
            border-radius: 22px;
            padding: 0.25rem 0.55rem;
            margin-top: 0.4rem;
        }
        .qty-step-btn {
            width: 28px;
            height: 28px;
            border-radius: 50%;
            border: none;
            background: #27272a;
            color: #fff;
            font-weight: 900;
            font-size: 1rem;
            cursor: pointer;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .qty-step-btn:active { background: var(--accent-red); }
        .del-meal-btn {
            width: 32px;
            height: 32px;
            border-radius: 50%;
            background: rgba(239,68,68,0.12);
            border: 1px solid rgba(239,68,68,0.25);
            color: var(--accent-red);
            font-size: 1.15rem;
            font-weight: 800;
            cursor: pointer;
            display: flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
        }

        /* Views */
        .view-section { display: none; }
        .view-section.active { display: block; }

        /* 5-TAB BOTTOM NAVIGATION BAR */
        .bottom-nav {
            position: fixed;
            bottom: 0;
            left: 0;
            right: 0;
            width: 100%;
            height: 68px;
            background: #0d0d10;
            border-top: 1px solid var(--border);
            display: flex;
            justify-content: space-around;
            align-items: center;
            z-index: 90;
        }
        .nav-btn {
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 0.25rem;
            color: var(--text-muted);
            text-decoration: none;
            font-size: 0.7rem;
            font-weight: 600;
            width: 60px;
        }
        .nav-btn.active { color: var(--accent-red); }
        .cam-fab {
            width: 58px;
            height: 58px;
            background: var(--accent-red);
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            color: #fff;
            margin-top: -26px;
            box-shadow: 0 6px 20px rgba(239, 68, 68, 0.45);
            border: 4px solid var(--bg-dark);
            cursor: pointer;eaders */
        .container {
            padding: 0.3rem 5%;
            max-width: 540px;
            margin: 0 auto;
            width: 100%;
        }
        .sec-head {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin: 1rem 0 0.6rem;
        }
        .sec-title {
            font-size: 1.12rem;
            font-weight: 800;
            letter-spacing: -0.2px;
        }
        .sec-more {
            font-size: 0.8rem;
            color: var(--text-muted);
            font-weight: 600;
            cursor: pointer;
        }
        .card {
            background: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 20px;
            padding: 1.2rem;
            margin-bottom: 0.85rem;
            width: 100%;
        }

        /* Budget Gauge (ALIGNED 3-COLUMN ROW) */
        .budget-row {
            display: grid;
            grid-template-columns: 72px 1fr 72px;
            align-items: center;
            text-align: center;
            gap: 0.25rem;
        }
        .side-stat-val {
            font-size: 1.3rem;
            font-weight: 800;
            margin: 0.2rem 0;
        }
        .gauge-wrap {
            position: relative;
            width: 184px;
            height: 104px;
            margin: 0 auto;
            overflow: hidden;
        }
        .gauge-arc {
            width: 184px;
            height: 184px;
            border-radius: 50%;
            border: 13px solid #27272a;
            border-top-color: var(--accent-red);
            border-left-color: var(--accent-red);
            transform: rotate(45deg);
        }
        .gauge-center {
            position: absolute;
            bottom: 2px;
            left: 0;
            width: 100%;
            text-align: center;
        }
        .goal-pill {
            background: var(--card-inner);
            border: 1px solid var(--border);
            color: #fff;
            padding: 0.42rem 1rem;
            border-radius: 22px;
            font-size: 0.8rem;
            font-weight: 700;
            display: inline-block;
            margin: 0.75rem auto 1.05rem;
            cursor: pointer;
        }

        /* Macros */
        .macro-row {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 0.75rem;
            border-top: 1px solid var(--border);
            padding-top: 0.95rem;
            text-align: left;
        }
        .m-title { font-size: 0.76rem; color: var(--text-muted); margin-bottom: 0.2rem; }
        .m-nums { font-size: 0.84rem; font-weight: 800; margin-bottom: 0.35rem; }
        .m-bar { height: 5px; background: #27272a; border-radius: 5px; overflow: hidden; }
        .m-fill { height: 100%; width: 0%; transition: width 0.35s ease; }

        /* EATEN HERO CARD */
        .eaten-hero-card {
            background: linear-gradient(180deg, #b91c1c 0%, #450a0a 100%);
            border: 1px solid rgba(239, 68, 68, 0.45);
            border-radius: 22px;
            padding: 1.4rem 1.2rem;
            text-align: center;
            margin-bottom: 0.85rem;
            position: relative;
            overflow: hidden;
        }
        .eaten-hero-card::after {
            content: '';
            position: absolute;
            bottom: 0;
            left: -10%;
            width: 120%;
            height: 52%;
            background: rgba(9, 9, 11, 0.35);
            border-radius: 50% 50% 0 0;
            pointer-events: none;
        }
        .log-now-btn {
            position: relative;
            z-index: 2;
            background: #09090b;
            color: #fff;
            border: 1px solid rgba(255,255,255,0.12);
            width: 82%;
            max-width: 260px;
            padding: 0.85rem 1.2rem;
            border-radius: 30px;
            font-size: 0.95rem;
            font-weight: 800;
            cursor: pointer;
            box-shadow: 0 8px 20px rgba(0,0,0,0.45);
        }

        /* BURNED WORKOUT BUTTON */
        .workout-wide-btn {
            width: 100%;
            background: rgba(239, 68, 68, 0.14);
            border: 1px solid rgba(239, 68, 68, 0.35);
            color: var(--accent-red);
            padding: 0.8rem;
            border-radius: 24px;
            font-size: 0.88rem;
            font-weight: 800;
            cursor: pointer;
            margin-top: 0.85rem;
        }

        /* WATER GLASSES */
        .cups-grid {
            display: grid;
            grid-template-columns: repeat(8, 1fr);
            gap: 0.4rem;
            margin: 1rem 0 0.8rem;
        }
        .water-cup {
            height: 40px;
            background: #e4e4e7;
            border-radius: 3px 3px 8px 8px;
            display: flex;
            align-items: center;
            justify-content: center;
            color: var(--accent-red);
            font-weight: 900;
            font-size: 1rem;
            cursor: pointer;
        }
        .water-cup.filled {
            background: var(--accent-red);
            color: #fff;
        }

        /* WEIGHT CARD & + Update Weight PILL */
        .update-weight-pill {
            background: rgba(239, 68, 68, 0.16);
            border: 1px solid rgba(239, 68, 68, 0.4);
            color: var(--accent-red);
            padding: 0.55rem 0.95rem;
            border-radius: 22px;
            font-size: 0.82rem;
            font-weight: 800;
            cursor: pointer;
            white-space: nowrap;
        }

        /* Transformation Mini Calendar */
        .cal-timeline-box {
            background: var(--card-inner);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 0.9rem;
            margin-top: 0.9rem;
        }
        .mini-cal-grid {
            display: grid;
            grid-template-columns: repeat(7, 1fr);
            gap: 0.25rem;
            margin-top: 0.65rem;
            text-align: center;
        }
        .mc-head { font-size: 0.65rem; color: var(--text-muted); font-weight: 700; }
        .mc-day {
            font-size: 0.72rem;
            padding: 0.32rem 0;
            border-radius: 7px;
            background: rgba(255,255,255,0.03);
            color: var(--text-muted);
            font-weight: 600;
        }
        .mc-day.today { border: 1px solid #fff; color: #fff; font-weight: 800; }
        .mc-day.target { background: var(--accent-red); color: #fff; font-weight: 900; }

        /* Buttons & Meal Rows */
        .btn-3d {
            background: var(--accent-red);
            color: #fff;
            border: none;
            width: 100%;
            padding: 0.9rem;
            border-radius: 14px;
            font-size: 0.95rem;
            font-weight: 800;
            cursor: pointer;
            box-shadow: 0 4px 0 var(--accent-red-dark);
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 0.5rem;
        }
        .btn-3d:active { transform: translateY(3px); box-shadow: 0 1px 0 var(--accent-red-dark); }

        .meal-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 0.6rem;
            padding: 0.85rem 0;
            border-bottom: 1px solid var(--border);
        }
        .meal-row:last-child { border-bottom: none; }
        .qty-stepper {
            display: inline-flex;
            align-items: center;
            gap: 0.55rem;
            background: var(--card-inner);
            border: 1px solid var(--border);
            border-radius: 22px;
            padding: 0.25rem 0.55rem;
            margin-top: 0.4rem;
        }
        .qty-step-btn {
            width: 28px;
            height: 28px;
            border-radius: 50%;
            border: none;
            background: #27272a;
            color: #fff;
            font-weight: 900;
            font-size: 1rem;
            cursor: pointer;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .qty-step-btn:active { background: var(--accent-red); }
        .del-meal-btn {
            width: 32px;
            height: 32px;
            border-radius: 50%;
            background: rgba(239,68,68,0.12);
            border: 1px solid rgba(239,68,68,0.25);
            color: var(--accent-red);
            font-size: 1.15rem;
            font-weight: 800;
            cursor: pointer;
            display: flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
        }

        /* Views */
        .view-section { display: none; }
        .view-section.active { display: block; }

        /* 5-TAB BOTTOM NAVIGATION BAR */
        .bottom-nav {
            position: fixed;
            bottom: 0;
            left: 0;
            right: 0;
            width: 100%;
            height: 68px;
            background: #0d0d10;
            border-top: 1px solid var(--border);
            display: flex;
            justify-content: space-around;
            align-items: center;
            z-index: 90;
        }
        .nav-btn {
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 0.25rem;
            color: var(--text-muted);
            text-decoration: none;
            font-size: 0.7rem;
            font-weight: 600;
            width: 60px;
        }
        .nav-btn.active { color: var(--accent-red); }
        .cam-fab {
            width: 58px;
            height: 58px;
            background: var(--accent-red);
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            color: #fff;
            margin-top: -26px;
            box-shadow: 0 6px 20px rgba(239, 68, 68, 0.45);
            border: 4px solid var(--bg-dark);
            cursor: pointer;
            justify-content: space-between;
            align-items: center;
            margin: 1.1rem 0 0.65rem;
        }
        .sec-title {
            font-size: 1.18rem;
            font-weight: 800;
            letter-spacing: -0.2px;
        }
        .sec-more {
            font-size: 0.82rem;
            color: var(--text-muted);
            font-weight: 600;
            cursor: pointer;
        }
        .card {
            background: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 20px;
            padding: 1.25rem;
            margin-bottom: 0.85rem;
            width: 100%;
        }

        /* Budget Gauge */
        .budget-row {
            display: grid;
            grid-template-columns: 74px 1fr 74px;
            align-items: center;
            text-align: center;
            gap: 0.25rem;
        }
        .side-stat-val {
            font-size: 1.35rem;
            font-weight: 800;
            margin: 0.2rem 0;
        }
        .gauge-wrap {
            position: relative;
            width: 186px;
            height: 106px;
            margin: 0 auto;
            overflow: hidden;
        }
        .gauge-arc {
            width: 186px;
            height: 186px;
            border-radius: 50%;
            border: 13px solid #27272a;
            border-top-color: var(--accent-red);
            border-left-color: var(--accent-red);
            transform: rotate(45deg);
        }
        .gauge-center {
            position: absolute;
            bottom: 2px;
            left: 0;
            width: 100%;
            text-align: center;
        }
        .goal-pill {
            background: var(--card-inner);
            border: 1px solid var(--border);
            color: #fff;
            padding: 0.45rem 1.05rem;
            border-radius: 22px;
            font-size: 0.8rem;
            font-weight: 700;
            display: inline-block;
            margin: 0.75rem auto 1.1rem;
            cursor: pointer;
        }

        /* Macros */
        .macro-row {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 0.75rem;
            border-top: 1px solid var(--border);
            padding-top: 1rem;
            text-align: left;
        }
        .m-title { font-size: 0.78rem; color: var(--text-muted); margin-bottom: 0.22rem; }
        .m-nums { font-size: 0.86rem; font-weight: 800; margin-bottom: 0.38rem; }
        .m-bar { height: 5px; background: #27272a; border-radius: 5px; overflow: hidden; }
        .m-fill { height: 100%; width: 0%; transition: width 0.35s ease; }

        /* EATEN HERO CARD (1:1 APPEDiet WAVE CARD IN BLACK & RED) */
        .eaten-hero-card {
            background: linear-gradient(180deg, #b91c1c 0%, #450a0a 100%);
            border: 1px solid rgba(239, 68, 68, 0.45);
            border-radius: 22px;
            padding: 1.45rem 1.2rem;
            text-align: center;
            margin-bottom: 0.85rem;
            position: relative;
            overflow: hidden;
        }
        .eaten-hero-card::after {
            content: '';
            position: absolute;
            bottom: 0;
            left: -10%;
            width: 120%;
            height: 52%;
            background: rgba(9, 9, 11, 0.35);
            border-radius: 50% 50% 0 0;
            pointer-events: none;
        }
        .log-now-btn {
            position: relative;
            z-index: 2;
            background: #09090b;
            color: #fff;
            border: 1px solid rgba(255,255,255,0.12);
            width: 82%;
            max-width: 260px;
            padding: 0.88rem 1.2rem;
            border-radius: 30px;
            font-size: 0.96rem;
            font-weight: 800;
            cursor: pointer;
            box-shadow: 0 8px 20px rgba(0,0,0,0.45);
        }

        /* WIDE PILL BUTTONS (+ Add Workout / + Log Feeling) */
        .workout-wide-btn {
            width: 100%;
            background: rgba(239, 68, 68, 0.14);
            border: 1px solid rgba(239, 68, 68, 0.35);
            color: var(--accent-red);
            padding: 0.82rem;
            border-radius: 24px;
            font-size: 0.88rem;
            font-weight: 800;
            cursor: pointer;
            margin-top: 0.9rem;
        }

        /* WATER GLASSES */
        .cups-grid {
            display: grid;
            grid-template-columns: repeat(8, 1fr);
            gap: 0.4rem;
            margin: 1rem 0 0.8rem;
        }
        .water-cup {
            height: 42px;
            background: #e4e4e7;
            border-radius: 3px 3px 8px 8px;
            display: flex;
            align-items: center;
            justify-content: center;
            color: var(--accent-red);
            font-weight: 900;
            font-size: 1rem;
            cursor: pointer;
        }
        .water-cup.filled {
            background: var(--accent-red);
            color: #fff;
        }

        /* WEIGHT CARD & + Update Weight PILL */
        .update-weight-pill {
            background: rgba(239, 68, 68, 0.16);
            border: 1px solid rgba(239, 68, 68, 0.4);
            color: var(--accent-red);
            padding: 0.58rem 1rem;
            border-radius: 22px;
            font-size: 0.84rem;
            font-weight: 800;
            cursor: pointer;
            white-space: nowrap;
        }

        /* Transformation Mini Calendar */
        .cal-timeline-box {
            background: var(--card-inner);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 0.9rem;
            margin-top: 0.9rem;
        }
        .mini-cal-grid {
            display: grid;
            grid-template-columns: repeat(7, 1fr);
            gap: 0.25rem;
            margin-top: 0.65rem;
            text-align: center;
        }
        .mc-head { font-size: 0.65rem; color: var(--text-muted); font-weight: 700; }
        .mc-day {
            font-size: 0.72rem;
            padding: 0.32rem 0;
            border-radius: 7px;
            background: rgba(255,255,255,0.03);
            color: var(--text-muted);
            font-weight: 600;
        }
        .mc-day.today { border: 1px solid #fff; color: #fff; font-weight: 800; }
        .mc-day.target { background: var(--accent-red); color: #fff; font-weight: 900; }

        /* MOOD CARD (1:1 APPEDiet BOTTOM SECTION) */
        .mood-row {
            display: flex;
            justify-content: center;
            gap: 0.85rem;
            margin: 0.4rem 0 0.85rem;
        }
        .mood-face {
            width: 48px;
            height: 48px;
            border-radius: 16px;
            background: var(--card-inner);
            border: 1px solid var(--border);
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 1.5rem;
            cursor: pointer;
            transition: transform 0.15s, border-color 0.2s;
        }
        .mood-face.selected {
            border-color: var(--accent-red);
            background: rgba(239,68,68,0.18);
            transform: scale(1.1);
        }

        /* Buttons & Meal Rows */
        .btn-3d {
            background: var(--accent-red);
            color: #fff;
            border: none;
            width: 100%;
            padding: 0.9rem;
            border-radius: 14px;
            font-size: 0.95rem;
            font-weight: 800;
            cursor: pointer;
            box-shadow: 0 4px 0 var(--accent-red-dark);
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 0.5rem;
        }
        .btn-3d:active { transform: translateY(3px); box-shadow: 0 1px 0 var(--accent-red-dark); }

        .meal-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 0.6rem;
            padding: 0.85rem 0;
            border-bottom: 1px solid var(--border);
        }
        .meal-row:last-child { border-bottom: none; }
        .qty-stepper {
            display: inline-flex;
            align-items: center;
            gap: 0.55rem;
            background: var(--card-inner);
            border: 1px solid var(--border);
            border-radius: 22px;
            padding: 0.25rem 0.55rem;
            margin-top: 0.4rem;
        }
        .qty-step-btn {
            width: 28px;
            height: 28px;
            border-radius: 50%;
            border: none;
            background: #27272a;
            color: #fff;
            font-weight: 900;
            font-size: 1rem;
            cursor: pointer;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .qty-step-btn:active { background: var(--accent-red); }
        .del-meal-btn {
            width: 32px;
            height: 32px;
            border-radius: 50%;
            background: rgba(239,68,68,0.12);
            border: 1px solid rgba(239,68,68,0.25);
            color: var(--accent-red);
            font-size: 1.15rem;
            font-weight: 800;
            cursor: pointer;
            display: flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
        }

        /* Views */
        .view-section { display: none; }
        .view-section.active { display: block; }

        /* 5-TAB BOTTOM NAVIGATION BAR (1:1 APPEDiet LAYOUT) */
        .bottom-nav {
            position: fixed;
            bottom: 0;
            left: 0;
            right: 0;
            width: 100%;
            height: 68px;
            background: #0d0d10;
            border-top: 1px solid var(--border);
            display: flex;
            justify-content: space-around;
            align-items: center;
            z-index: 90;
        }
        .nav-btn {
            display: flex;
            flex-direction: column;
            align-items: center;
            geaders */
        .container {
            padding: 0.3rem 5%;
            max-width: 540px;
            margin: 0 auto;
            width: 100%;
        }
        .sec-head {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin: 1rem 0 0.6rem;
        }
        .sec-title {
            font-size: 1.12rem;
            font-weight: 800;
            letter-spacing: -0.2px;
        }
        .sec-more {
            font-size: 0.8rem;
            color: var(--text-muted);
            font-weight: 600;
            cursor: pointer;
        }
        .card {
            background: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 20px;
            padding: 1.2rem;
            margin-bottom: 0.85rem;
            width: 100%;
        }

        /* Budget Gauge (ALIGNED 3-COLUMN ROW) */
        .budget-row {
            display: grid;
            grid-template-columns: 72px 1fr 72px;
            align-items: center;
            text-align: center;
            gap: 0.25rem;
        }
        .side-stat-val {
            font-size: 1.3rem;
            font-weight: 800;
            margin: 0.2rem 0;
        }
        .gauge-wrap {
            position: relative;
            width: 184px;
            height: 104px;
            margin: 0 auto;
            overflow: hidden;
        }
        .gauge-arc {
            width: 184px;
            height: 184px;
            border-radius: 50%;
            border: 13px solid #27272a;
            border-top-color: var(--accent-red);
            border-left-color: var(--accent-red);
            transform: rotate(45deg);
        }
        .gauge-center {
            position: absolute;
            bottom: 2px;
            left: 0;
            width: 100%;
            text-align: center;
        }
        .goal-pill {
            background: var(--card-inner);
            border: 1px solid var(--border);
            color: #fff;
            padding: 0.42rem 1rem;
            border-radius: 22px;
            font-size: 0.8rem;
            font-weight: 700;
            display: inline-block;
            margin: 0.75rem auto 1.05rem;
            cursor: pointer;
        }

        /* Macros */
        .macro-row {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 0.75rem;
            border-top: 1px solid var(--border);
            padding-top: 0.95rem;
            text-align: left;
        }
        .m-title { font-size: 0.76rem; color: var(--text-muted); margin-bottom: 0.2rem; }
        .m-nums { font-size: 0.84rem; font-weight: 800; margin-bottom: 0.35rem; }
        .m-bar { height: 5px; background: #27272a; border-radius: 5px; overflow: hidden; }
        .m-fill { height: 100%; width: 0%; transition: width 0.35s ease; }

        /* EATEN HERO CARD */
        .eaten-hero-card {
            background: linear-gradient(180deg, #b91c1c 0%, #450a0a 100%);
            border: 1px solid rgba(239, 68, 68, 0.45);
            border-radius: 22px;
            padding: 1.4rem 1.2rem;
            text-align: center;
            margin-bottom: 0.85rem;
            position: relative;
            overflow: hidden;
        }
        .eaten-hero-card::after {
            content: '';
            position: absolute;
            bottom: 0;
            left: -10%;
            width: 120%;
            height: 52%;
            background: rgba(9, 9, 11, 0.35);
            border-radius: 50% 50% 0 0;
            pointer-events: none;
        }
        .log-now-btn {
            position: relative;
            z-index: 2;
            background: #09090b;
            color: #fff;
            border: 1px solid rgba(255,255,255,0.12);
            width: 82%;
            max-width: 260px;
            padding: 0.85rem 1.2rem;
            border-radius: 30px;
            font-size: 0.95rem;
            font-weight: 800;
            cursor: pointer;
            box-shadow: 0 8px 20px rgba(0,0,0,0.45);
        }

        /* BURNED WORKOUT BUTTON */
        .workout-wide-btn {
            width: 100%;
            background: rgba(239, 68, 68, 0.14);
            border: 1px solid rgba(239, 68, 68, 0.35);
            color: var(--accent-red);
            padding: 0.8rem;
            border-radius: 24px;
            font-size: 0.88rem;
            font-weight: 800;
            cursor: pointer;
            margin-top: 0.85rem;
        }

        /* WATER GLASSES */
        .cups-grid {
            display: grid;
            grid-template-columns: repeat(8, 1fr);
            gap: 0.4rem;
            margin: 1rem 0 0.8rem;
        }
        .water-cup {
            height: 40px;
            background: #e4e4e7;
            border-radius: 3px 3px 8px 8px;
            display: flex;
            align-items: center;
            justify-content: center;
            color: var(--accent-red);
            font-weight: 900;
            font-size: 1rem;
            cursor: pointer;
        }
        .water-cup.filled {
            background: var(--accent-red);
            color: #fff;
        }

        /* WEIGHT CARD & + Update Weight PILL */
        .update-weight-pill {
            background: rgba(239, 68, 68, 0.16);
            border: 1px solid rgba(239, 68, 68, 0.4);
            color: var(--accent-red);
            padding: 0.55rem 0.95rem;
            border-radius: 22px;
            font-size: 0.82rem;
            font-weight: 800;
            cursor: pointer;
            white-space: nowrap;
        }

        /* Transformation Mini Calendar */
        .cal-timeline-box {
            background: var(--card-inner);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 0.9rem;
            margin-top: 0.9rem;
        }
        .mini-cal-grid {
            display: grid;
            grid-template-columns: repeat(7, 1fr);
            gap: 0.25rem;
            margin-top: 0.65rem;
            text-align: center;
        }
        .mc-head { font-size: 0.65rem; color: var(--text-muted); font-weight: 700; }
        .mc-day {
            font-size: 0.72rem;
            padding: 0.32rem 0;
            border-radius: 7px;
            background: rgba(255,255,255,0.03);
            color: var(--text-muted);
            font-weight: 600;
        }
        .mc-day.today { border: 1px solid #fff; color: #fff; font-weight: 800; }
        .mc-day.target { background: var(--accent-red); color: #fff; font-weight: 900; }

        /* Buttons & Meal Rows */
        .btn-3d {
            background: var(--accent-red);
            color: #fff;
            border: none;
            width: 100%;
            padding: 0.9rem;
            border-radius: 14px;
            font-size: 0.95rem;
            font-weight: 800;
            cursor: pointer;
            box-shadow: 0 4px 0 var(--accent-red-dark);
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 0.5rem;
        }
        .btn-3d:active { transform: translateY(3px); box-shadow: 0 1px 0 var(--accent-red-dark); }

        .meal-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 0.6rem;
            padding: 0.85rem 0;
            border-bottom: 1px solid var(--border);
        }
        .meal-row:last-child { border-bottom: none; }
        .qty-stepper {
            display: inline-flex;
            align-items: center;
            gap: 0.55rem;
            background: var(--card-inner);
            border: 1px solid var(--border);
            border-radius: 22px;
            padding: 0.25rem 0.55rem;
            margin-top: 0.4rem;
        }
        .qty-step-btn {
            width: 28px;
            height: 28px;
            border-radius: 50%;
            border: none;
            background: #27272a;
            color: #fff;
            font-weight: 900;
            font-size: 1rem;
            cursor: pointer;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .qty-step-btn:active { background: var(--accent-red); }
        .del-meal-btn {
            width: 32px;
            height: 32px;
            border-radius: 50%;
            background: rgba(239,68,68,0.12);
            border: 1px solid rgba(239,68,68,0.25);
            color: var(--accent-red);
            font-size: 1.15rem;
            font-weight: 800;
            cursor: pointer;
            display: flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
        }

        /* Views */
        .view-section { display: none; }
        .view-section.active { display: block; }

        /* 5-TAB BOTTOM NAVIGATION BAR */
        .bottom-nav {
            position: fixed;
            bottom: 0;
            left: 0;
            right: 0;
            width: 100%;
            height: 68px;
            background: #0d0d10;
            border-top: 1px solid var(--border);
            display: flex;
            justify-content: space-around;
            align-items: center;
            z-index: 90;
        }
        .nav-btn {
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 0.25rem;
            color: var(--text-muted);
            text-decoration: none;
            font-size: 0.7rem;
            font-weight: 600;
            width: 60px;
        }
        .nav-btn.active { color: var(--accent-red); }
        .cam-fab {
            width: 58px;
            height: 58px;
            background: var(--accent-red);
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            color: #fff;
            margin-top: -26px;
            box-shadow: 0 6px 20px rgba(239, 68, 68, 0.45);
            border: 4px solid var(--bg-dark);
            cursor: pointer;or: var(--text-muted); margin-bottom: 0.25rem; }
        .m-nums { font-size: 0.86rem; font-weight: 800; margin-bottom: 0.4rem; }
        .m-bar { height: 5px; background: #27272a; border-radius: 5px; overflow: hidden; }
        .m-fill { height: 100%; width: 0%; transition: width 0.4s ease; }

        /* EATEN HERO CARD (SAME LAYOUT IN YOUR DARK RED/BLACK PALETTE) */
        .eaten-hero-card {
            background: linear-gradient(180deg, #b91c1c 0%, #450a0a 100%);
            border: 1px solid rgba(239, 68, 68, 0.45);
            border-radius: 22px; padding: 1.4rem 1.2rem; text-align: center; margin-bottom: 0.8rem;
            position: relative; overflow: hidden;
        }
        .eaten-hero-card::after {
            content: ''; position: absolute; bottom: 0; left: -10%; width: 120%; height: 52%;
            background: rgba(9, 9, 11, 0.35); border-radius: 50% 50% 0 0; pointer-events: none;
        }
        .log-now-btn {
            position: relative; z-index: 2;
            background: #09090b; color: #fff; border: 1px solid rgba(255,255,255,0.12);
            width: 82%; max-width: 260px; padding: 0.85rem 1.2rem;
            border-radius: 30px; font-size: 0.95rem; font-weight: 800; cursor: pointer;
            box-shadow: 0 8px 20px rgba(0,0,0,0.45); transition: transform 0.12s;
        }
        .log-now-btn:active { transform: scale(0.97); }

        /* BURNED WORKOUT BUTTON */
        .workout-wide-btn {
            width: 100%; background: rgba(239, 68, 68, 0.14); border: 1px solid rgba(239, 68, 68, 0.35);
            color: var(--accent-red); padding: 0.8rem; border-radius: 24px;
            font-size: 0.88rem; font-weight: 800; cursor: pointer; margin-top: 0.9rem;
        }
        .workout-wide-btn:active { background: rgba(239, 68, 68, 0.25); }

        /* WATER GLASSES (WHITE CUPS + RED ACCENT) */
        .cups-grid { display: grid; grid-template-columns: repeat(8, 1fr); gap: 0.45rem; margin: 1rem 0 0.8rem; }
        .water-cup {
            height: 42px; background: #e4e4e7; border-radius: 3px 3px 8px 8px;
            display: flex; align-items: center; justify-content: center;
            color: var(--accent-red); font-weight: 900; font-size: 1.05rem; cursor: pointer;
            transition: transform 0.15s, background 0.2s;
        }
        .water-cup.filled { background: var(--accent-red); color: #fff; box-shadow: 0 4px 12px rgba(239,68,68,0.4); }
        .water-cup:active { transform: scale(0.92); }

        /* WEIGHT CARD & + Update Weight PILL */
        .update-weight-pill {
            background: rgba(239, 68, 68, 0.16); border: 1px solid rgba(239, 68, 68, 0.4);
            color: var(--accent-red); padding: 0.55rem 1rem; border-radius: 22px;
            font-size: 0.84rem; font-weight: 800; cursor: pointer;
        }

        /* Transformation Mini Calendar */
        .cal-timeline-box {
            background: var(--card-inner); border: 1px solid var(--border);
            border-radius: 14px; padding: 0.9rem; margin-top: 0.9rem;
        }
        .mini-cal-grid { display: grid; grid-template-columns: repeat(7, 1fr); gap: 0.28rem; margin-top: 0.65rem; text-align: center; }
        .mc-head { font-size: 0.65rem; color: var(--text-muted); font-weight: 700; }
        .mc-day {
            font-size: 0.72rem; padding: 0.32rem 0; border-radius: 7px;
            background: rgba(255,255,255,0.03); color: var(--text-muted); font-weight: 600;
        }
        .mc-day.today { border: 1px solid #fff; color: #fff; font-weight: 800; }
        .mc-day.target { background: var(--accent-red); color: #fff; font-weight: 900; box-shadow: 0 2px 10px rgba(239,68,68,0.5); }

        /* Buttons & Meal Rows */
        .btn-3d {
            background: var(--accent-red); color: #fff; border: none; width: 100%; padding: 0.9rem;
            border-radius: 14px; font-size: 0.95rem; font-weight: 800; cursor: pointer;
            box-shadow: 0 4px 0 var(--accent-red-dark); transition: transform 0.1s, box-shadow 0.1s;
            display: inline-flex; align-items: center; justify-content: center; gap: 0.5rem;
        }
        .btn-3d:active { transform: translateY(4px); box-shadow: 0 0 0 var(--accent-red-dark); }
        .meal-row {
            display: flex; justify-content: space-between; align-items: center; gap: 0.6rem;
            padding: 0.8rem 0; border-bottom: 1px solid var(--border);
        }
        .meal-row:last-child { border-bottom: none; }
        .qty-stepper {
            display: inline-flex; align-items: center; gap: 0.45rem;
            background: var(--card-inner); border: 1px solid var(--border);
            border-radius: 20px; padding: 0.2rem 0.45rem; margin-top: 0.35rem;
        }
        .qty-step-btn {
            width: 24px; height: 24px; border-radius: 50%; border: none;
            background: #27272a; color: #fff; font-weight: 800; font-size: 0.95rem;
            cursor: pointer; display: flex; align-items: center; justify-content: center;
        }
        .qty-step-btn:active { background: var(--accent-red); }

        /* Views */
        .view-section { display: none; }
        .view-section.active { display: block; }

        /* 5-TAB BOTTOM NAVIGATION BAR (MATCHING REFERENCE LAYOUT) */
        .bottom-nav {
            position: fixed; bottom: 0; left: 0; width: 100%; height: 68px;
            background: #0d0d10; border-top: 1px solid var(--border);
            display: flex; justify-content: space-around; align-items: center; z-index: 90;
        }
        .nav-btn {
            display: flex; flex-direction: column; align-items: center; gap: 0.25rem;
            color: var(--text-muted); text-decoration: none; font-size: 0.7rem; font-weight: 600; width: 62px;
        }
        .nav-btn.active { color: var(--accent-red); }
        .cam-fab {
            width: 58px; height: 58px; background: var(--accent-red); border-radius: 50%;
            display: flex; align-items: center; justify-content: center; color: #fff;
            margin-top: -26px; box-shadow: 0 6px 20px rgba(239, 68, 68, 0.45);
            border: 4px solid var(--bg-dark); cursor: pointer;
        }

        /* MODALS & SHEETS */
        .modal {
            display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%;
            background: rgba(0,0,0,0.85); backdrop-filter: blur(6px); z-index: 200; align-items: flex-end; justify-content: center;
        }
        .modal-sheet {
            background: var(--card-bg); border-top: 1px solid var(--border); width: 100%; max-width: 540px;
            border-radius: 26px 26px 0 0; padding: 1.3rem 1.2rem 1.8rem; max-height: 90vh; overflow-y: auto;
        }
        .search-pill {
            background: var(--bg-dark); border: 1px solid var(--border); border-radius: 24px;
            padding: 0.75rem 1rem; display: flex; align-items: center; gap: 0.6rem; margin-bottom: 1rem;
        }
        .search-pill input { background: none; border: none; color: #fff; outline: none; width: 100%; font-size: 0.92rem; }
        .sheet-tabs {
            display: flex; gap: 1.1rem; border-bottom: 1px solid var(--border);
            padding-bottom: 0.6rem; margin-bottom: 1rem; font-size: 0.85rem; font-weight: 700;
        }
        .s-tab { color: var(--text-muted); cursor: pointer; padding-bottom: 0.3rem; }
        .s-tab.active { color: var(--accent-red); border-bottom: 2px solid var(--accent-red); }

        .action-cards-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.55rem; margin-bottom: 1.1rem; }
        .act-card {
            border-radius: 14px; padding: 0.85rem 0.3rem; text-align: center; cursor: pointer;
            display: flex; flex-direction: column; align-items: center; gap: 0.45rem;
            font-size: 0.74rem; font-weight: 700; color: #fff; border: 1px solid rgba(255,255,255,0.06);
            background: var(--card-inner);
        }

        .food-preset-row {
            display: flex; justify-content: space-between; align-items: center; gap: 0.6rem;
            background: var(--card-inner); border: 1px solid var(--border);
            padding: 0.75rem 0.9rem; border-radius: 14px; margin-bottom: 0.6rem;
        }
        .plus-circle {
            width: 34px; height: 34px; border-radius: 50%; background: #27272a; color: var(--accent-red);
            border: 1px solid var(--border); font-size: 1.25rem; font-weight: 700;
            display: flex; align-items: center; justify-content: center; cursor: pointer; flex-shrink: 0;
        }

        /* COOL AI COACH CHAT UI */
        .coach-header-card {
            display: flex; align-items: center; gap: 0.75rem;
            background: linear-gradient(135deg, #241012, #18181c);
            border: 1px solid rgba(239,68,68,0.35); border-radius: 16px; padding: 0.85rem 1rem; margin-bottom: 0.85rem;
        }
        .coach-avatar {
            width: 42px; height: 42px; border-radius: 14px;
            background: linear-gradient(135deg, #ef4444, #991b1b);
            display: flex; align-items: center; justify-content: center; font-size: 1.25rem; font-weight: 900;
            box-shadow: 0 4px 15px rgba(239,68,68,0.4); flex-shrink: 0;
        }
        .chat-stream {
            max-height: 44vh; overflow-y: auto; display: flex; flex-direction: column; gap: 0.75rem;
            padding: 0.2rem 0.1rem 0.8rem; margin-bottom: 0.6rem;
        }
        .chat-bubble-ai {
            align-self: flex-start; max-width: 92%;
            background: rgba(30, 30, 36, 0.95); border: 1px solid rgba(255,255,255,0.08);
            border-left: 3px solid var(--accent-red);
            padding: 0.85rem 1rem; border-radius: 4px 16px 16px 16px;
            font-size: 0.86rem; line-height: 1.5; color: #f4f4f5;
            box-shadow: 0 6px 18px rgba(0,0,0,0.35);
        }
        .chat-bubble-user {
            align-self: flex-end; max-width: 82%;
            background: linear-gradient(135deg, #ef4444, #b91c1c);
            padding: 0.7rem 1rem; border-radius: 16px 16px 4px 16p; margin-bottom: 0.25rem; }
        .m-nums { font-size: 0.86rem; font-weight: 800; margin-bottom: 0.4rem; }
        .m-bar { height: 5px; background: #27272a; border-radius: 5px; overflow: hidden; }
        .m-fill { height: 100%; width: 0%; transition: width 0.4s ease; }

        /* EATEN HERO CARD (RED/BLACK VERSION OF 20300.jpg) */
        .eaten-hero-card {
            background: linear-gradient(180deg, #b91c1c 0%, #450a0a 100%);
            border: 1px solid rgba(239, 68, 68, 0.45);
            border-radius: 22px; padding: 1.4rem 1.2rem; text-align: center; margin-bottom: 0.8rem;
            position: relative; overflow: hidden;
        }
        .eaten-hero-card::after {
            content: ''; position: absolute; bottom: 0; left: -10%; width: 120%; height: 52%;
            background: rgba(9, 9, 11, 0.35); border-radius: 50% 50% 0 0; pointer-events: none;
        }
        .log-now-btn {
            position: relative; z-index: 2;
            background: #09090b; color: #fff; border: 1px solid rgba(255,255,255,0.12);
            width: 82%; max-width: 260px; padding: 0.85rem 1.2rem;
            border-radius: 30px; font-size: 0.95rem; font-weight: 800; cursor: pointer;
            box-shadow: 0 8px 20px rgba(0,0,0,0.45); transition: transform 0.12s;
        }
        .log-now-btn:active { transform: scale(0.97); }

        /* BURNED WORKOUT BUTTON */
        .workout-wide-btn {
            width: 100%; background: rgba(239, 68, 68, 0.14); border: 1px solid rgba(239, 68, 68, 0.35);
            color: var(--accent-red); padding: 0.8rem; border-radius: 24px;
            font-size: 0.88rem; font-weight: 800; cursor: pointer; margin-top: 0.9rem;
        }
        .workout-wide-btn:active { background: rgba(239, 68, 68, 0.25); }

        /* WATER GLASSES (WHITE CUPS + RED ACCENT) */
        .cups-grid { display: grid; grid-template-columns: repeat(8, 1fr); gap: 0.45rem; margin: 1rem 0 0.8rem; }
        .water-cup {
            height: 42px; background: #e4e4e7; border-radius: 3px 3px 8px 8px;
            display: flex; align-items: center; justify-content: center;
            color: var(--accent-red); font-weight: 900; font-size: 1.05rem; cursor: pointer;
            transition: transform 0.15s, background 0.2s;
        }
        .water-cup.filled { background: var(--accent-red); color: #fff; box-shadow: 0 4px 12px rgba(239,68,68,0.4); }
        .water-cup:active { transform: scale(0.92); }

        /* WEIGHT CARD & + Update Weight PILL */
        .update-weight-pill {
            background: rgba(239, 68, 68, 0.16); border: 1px solid rgba(239, 68, 68, 0.4);
            color: var(--accent-red); padding: 0.55rem 1rem; border-radius: 22px;
            font-size: 0.84rem; font-weight: 800; cursor: pointer;
        }

        /* Transformation Mini Calendar */
        .cal-timeline-box {
            background: var(--card-inner); border: 1px solid var(--border);
            border-radius: 14px; padding: 0.9rem; margin-top: 0.9rem;
        }
        .mini-cal-grid { display: grid; grid-template-columns: repeat(7, 1fr); gap: 0.28rem; margin-top: 0.65rem; text-align: center; }
        .mc-head { font-size: 0.65rem; color: var(--text-muted); font-weight: 700; }
        .mc-day {
            font-size: 0.72rem; padding: 0.32rem 0; border-radius: 7px;
            background: rgba(255,255,255,0.03); color: var(--text-muted); font-weight: 600;
        }
        .mc-day.today { border: 1px solid #fff; color: #fff; font-weight: 800; }
        .mc-day.target { background: var(--accent-red); color: #fff; font-weight: 900; box-shadow: 0 2px 10px rgba(239,68,68,0.5); }

        /* Buttons & Meal Rows */
        .btn-3d {
            background: var(--accent-red); color: #fff; border: none; width: 100%; padding: 0.9rem;
            border-radius: 14px; font-size: 0.95rem; font-weight: 800; cursor: pointer;
            box-shadow: 0 4px 0 var(--accent-red-dark); transition: transform 0.1s, box-shadow 0.1s;
            display: inline-flex; align-items: center; justify-content: center; gap: 0.5rem;
        }
        .btn-3d:active { transform: translateY(4px); box-shadow: 0 0 0 var(--accent-red-dark); }
        .meal-row {
            display: flex; justify-content: space-between; align-items: center; gap: 0.6rem;
            padding: 0.8rem 0; border-bottom: 1px solid var(--border);
        }
        .meal-row:last-child { border-bottom: none; }
        .qty-stepper {
            display: inline-flex; align-items: center; gap: 0.45rem;
            background: var(--card-inner); border: 1px solid var(--border);
            border-radius: 20px; padding: 0.2rem 0.45rem; margin-top: 0.35rem;
        }
        .qty-step-btn {
            width: 24px; height: 24px; border-radius: 50%; border: none;
            background: #27272a; color: #fff; font-weight: 800; font-size: 0.95rem;
            cursor: pointer; display: flex; align-items: center; justify-content: center;
        }
        .qty-step-btn:active { background: var(--accent-red); }

        /* Views */
        .view-section { display: none; }
        .view-section.active { display: block; }

        /* 5-TAB BOTTOM NAVIGATION BAR (MATCHING SCREENSHOT 20300.jpg) */
        .bottom-nav {
            position: fixed; bottom: 0; left: 0; width: 100%; height: 68px;
            background: #0d0d10; border-top: 1px solid var(--border);
            display: flex; justify-content: space-around; align-items: center; z-index: 90;
        }
        .nav-btn {
            display: flex; flex-direction: column; align-items: center; gap: 0.25rem;
            color: var(--text-muted); text-decoration: none; font-size: 0.7rem; font-weight: 600; width: 62px;
        }
        .nav-btn.active { color: var(--accent-red); }
        .cam-fab {
            width: 58px; height: 58px; background: var(--accent-red); border-radius: 50%;
            display: flex; align-items: center; justify-content: center; color: #fff;
            margin-top: -26px; box-shadow: 0 6px 20px rgba(239, 68, 68, 0.45);
            border: 4px solid var(--bg-dark); cursor: pointer;
        }

        /* MODALS & SHEETS */
        .modal {
            display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%;
            background: rgba(0,0,0,0.85); backdrop-filter: blur(6px); z-index: 200; align-items: flex-end; justify-content: center;
        }
        .modal-sheet {
            background: var(--card-bg); border-top: 1px solid var(--border); width: 100%; max-width: 540px;
            border-radius: 26px 26px 0 0; padding: 1.3rem 1.2rem 1.8rem; max-height: 90vh; overflow-y: auto;
        }
        .search-pill {
            background: var(--bg-dark); border: 1px solid var(--border); border-radius: 24px;
            padding: 0.75rem 1rem; display: flex; align-items: center; gap: 0.6rem; margin-bottom: 1rem;
        }
        .search-pill input { background: none; border: none; color: #fff; outline: none; width: 100%; font-size: 0.92rem; }
        .sheet-tabs {
            display: flex; gap: 1.1rem; border-bottom: 1px solid var(--border);
            padding-bottom: 0.6rem; margin-bottom: 1rem; font-size: 0.85rem; font-weight: 700;
        }
        .s-tab { color: var(--text-muted); cursor: pointer; padding-bottom: 0.3rem; }
        .s-tab.active { color: var(--accent-red); border-bottom: 2px solid var(--accent-red); }

        .action-cards-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.55rem; margin-bottom: 1.1rem; }
        .act-card {
            border-radius: 14px; padding: 0.85rem 0.3rem; text-align: center; cursor: pointer;
            display: flex; flex-direction: column; align-items: center; gap: 0.45rem;
            font-size: 0.74rem; font-weight: 700; color: #fff; border: 1px solid rgba(255,255,255,0.06);
        }
        .act-scan { background: #33291a; }
        .act-barcode { background: #193125; }
        .act-say { background: #1c2235; }
        .act-quick { background: #322325; }

        .food-preset-row {
            display: flex; justify-content: space-between; align-items: center; gap: 0.6rem;
            background: var(--card-inner); border: 1px solid var(--border);
            padding: 0.75rem 0.9rem; border-radius: 14px; margin-bottom: 0.6rem;
        }
        .plus-circle {
            width: 34px; height: 34px; border-radius: 50%; background: #27272a; color: var(--accent-red);
            border: 1px solid var(--border); font-size: 1.25rem; font-weight: 700;
            display: flex; align-items: center; justify-content: center; cursor: pointer; flex-shrink: 0;
        }

        /* COOL AI COACH CHAT UI */
        .coach-header-card {
            display: flex; align-items: center; gap: 0.75rem;
            background: linear-gradient(135deg, #241012, #18181c);
            border: 1px solid rgba(239,68,68,0.35); border-radius: 16px; padding: 0.85rem 1rem; margin-bottom: 0.85rem;
        }
        .coach-avatar {
            width: 42px; height: 42px; border-radius: 14px;
            background: linear-gradient(135deg, #ef4444, #991b1b);
            display: flex; align-items: center; justify-content: center; font-size: 1.25rem; font-weight: 900;
            box-shadow: 0 4px 15px rgba(239,68,68,0.4); flex-shrink: 0;
        }
        .chat-stream {
            max-height: 44vh; overflow-y: auto; display: flex; flex-direction: column; gap: 0.75rem;
            padding: 0.2rem 0.1rem 0.8rem; margin-bottom: 0.6rem;
        }
        .chat-bubble-ai {
            align-self: flex-start; max-width: 92%;
            background: rgba(30, 30, 36, 0.95); border: 1px solid rgba(255,255,255,0.08);
            border-left: 3px solid var(--accent-red);
            padding: 0.85rem 1rem; border-radius: 4px 16px 16px 16px;
            font-size: 0.86rem; line-height: 1.5; color: #f4f4f5;
            box-shadow: 0 6px 18px rgba(0,0,0,0.35);
        }
        .chat-bubble-user {
            align-self: flex-end; max-width: 82%;
            background: linearder: 1px solid rgba(239, 68, 68, 0.4);
            border-radius: 18px; padding: 1.3rem 1.2rem; text-align: center; margin-bottom: 1rem;
        }
        .btn-3d {
            background: var(--accent-red); color: #fff; border: none; width: 100%; padding: 0.9rem;
            border-radius: 14px; font-size: 0.95rem; font-weight: 800; cursor: pointer;
            box-shadow: 0 4px 0 var(--accent-red-dark); transition: transform 0.1s, box-shadow 0.1s;
            display: inline-flex; align-items: center; justify-content: center; gap: 0.5rem;
        }
        .btn-3d:active { transform: translateY(4px); box-shadow: 0 0 0 var(--accent-red-dark); }
        .btn-dark {
            background: var(--card-inner); color: #fff; border: 1px solid var(--border);
            width: 100%; padding: 0.75rem; border-radius: 12px; font-weight: 700;
            font-size: 0.85rem; cursor: pointer; margin-top: 0.6rem;
        }

        /* Meal Rows & Quantity Controls */
        .meal-row {
            display: flex; justify-content: space-between; align-items: center; gap: 0.6rem;
            padding: 0.85rem 0; border-bottom: 1px solid var(--border);
        }
        .meal-row:last-child { border-bottom: none; }
        .qty-stepper {
            display: inline-flex; align-items: center; gap: 0.45rem;
            background: var(--card-inner); border: 1px solid var(--border);
            border-radius: 20px; padding: 0.2rem 0.45rem; margin-top: 0.35rem;
        }
        .qty-step-btn {
            width: 24px; height: 24px; border-radius: 50%; border: none;
            background: #27272a; color: #fff; font-weight: 800; font-size: 0.95rem;
            cursor: pointer; display: flex; align-items: center; justify-content: center;
        }
        .qty-step-btn:active { background: var(--accent-red); }

        /* Water Cups */
        .cups-grid { display: grid; grid-template-columns: repeat(8, 1fr); gap: 0.4rem; margin: 0.8rem 0; }
        .water-cup {
            height: 36px; background: var(--card-inner); border: 1px solid var(--border);
            border-radius: 4px 4px 8px 8px; display: flex; align-items: center; justify-content: center;
            color: var(--accent-red); font-weight: 800; cursor: pointer;
        }
        .water-cup.filled { background: var(--accent-red); color: #fff; border-color: var(--accent-red); }

        /* Target Achievement Calendar */
        .cal-timeline-box {
            background: var(--card-inner); border: 1px solid var(--border);
            border-radius: 14px; padding: 0.9rem; margin-top: 0.9rem;
        }
        .mini-cal-grid { display: grid; grid-template-columns: repeat(7, 1fr); gap: 0.28rem; margin-top: 0.65rem; text-align: center; }
        .mc-head { font-size: 0.65rem; color: var(--text-muted); font-weight: 700; }
        .mc-day {
            font-size: 0.72rem; padding: 0.32rem 0; border-radius: 7px;
            background: rgba(255,255,255,0.03); color: var(--text-muted); font-weight: 600;
        }
        .mc-day.today { border: 1px solid #fff; color: #fff; font-weight: 800; }
        .mc-day.target { background: var(--accent-red); color: #fff; font-weight: 900; box-shadow: 0 2px 10px rgba(239,68,68,0.5); }

        /* Views */
        .view-section { display: none; }
        .view-section.active { display: block; }

        /* ORIGINAL 3-TAB BOTTOM NAV + CENTER FAB */
        .bottom-nav {
            position: fixed; bottom: 0; left: 0; width: 100%; height: 68px;
            background: #0d0d10; border-top: 1px solid var(--border);
            display: flex; justify-content: space-around; align-items: center; z-index: 90;
        }
        .nav-btn {
            display: flex; flex-direction: column; align-items: center; gap: 0.25rem;
            color: var(--text-muted); text-decoration: none; font-size: 0.72rem; font-weight: 600; width: 70px;
        }
        .nav-btn.active { color: var(--accent-red); }
        .cam-fab {
            width: 58px; height: 58px; background: var(--accent-red); border-radius: 50%;
            display: flex; align-items: center; justify-content: center; color: #fff;
            margin-top: -26px; box-shadow: 0 6px 20px rgba(239, 68, 68, 0.45);
            border: 4px solid var(--bg-dark); cursor: pointer;
        }

        /* FOOD LOGGER & AI MODALS */
        .modal {
            display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%;
            background: rgba(0,0,0,0.85); backdrop-filter: blur(6px); z-index: 200; align-items: flex-end; justify-content: center;
        }
        .modal-sheet {
            background: var(--card-bg); border-top: 1px solid var(--border); width: 100%; max-width: 540px;
            border-radius: 26px 26px 0 0; padding: 1.3rem 1.2rem 1.8rem; max-height: 90vh; overflow-y: auto;
        }
        .search-pill {
            background: var(--bg-dark); border: 1px solid var(--border); border-radius: 24px;
            padding: 0.75rem 1rem; display: flex; align-items: center; gap: 0.6rem; margin-bottom: 1rem;
        }
        .search-pill input { background: none; border: none; color: #fff; outline: none; width: 100%; font-size: 0.92rem; }
        .sheet-tabs {
            display: flex; gap: 1.1rem; border-bottom: 1px solid var(--border);
            padding-bottom: 0.6rem; margin-bottom: 1rem; font-size: 0.85rem; font-weight: 700;
        }
        .s-tab { color: var(--text-muted); cursor: pointer; padding-bottom: 0.3rem; }
        .s-tab.active { color: var(--accent-red); border-bottom: 2px solid var(--accent-red); }

        .action-cards-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.55rem; margin-bottom: 1.1rem; }
        .act-card {
            border-radius: 14px; padding: 0.85rem 0.3rem; text-align: center; cursor: pointer;
            display: flex; flex-direction: column; align-items: center; gap: 0.45rem;
            font-size: 0.74rem; font-weight: 700; color: #fff; border: 1px solid rgba(255,255,255,0.06);
        }
        .act-scan { background: #33291a; }
        .act-barcode { background: #193125; }
        .act-say { background: #1c2235; }
        .act-quick { background: #322325; }

        .food-preset-row {
            display: flex; justify-content: space-between; align-items: center; gap: 0.6rem;
            background: var(--card-inner); border: 1px solid var(--border);
            padding: 0.75rem 0.9rem; border-radius: 14px; margin-bottom: 0.6rem;
        }
        .plus-circle {
            width: 34px; height: 34px; border-radius: 50%; background: #27272a; color: var(--accent-red);
            border: 1px solid var(--border); font-size: 1.25rem; font-weight: 700;
            display: flex; align-items: center; justify-content: center; cursor: pointer; flex-shrink: 0;
        }

        /* COOL AI COACH CHAT UI */
        .coach-header-card {
            display: flex; align-items: center; gap: 0.75rem;
            background: linear-gradient(135deg, #241012, #18181c);
            border: 1px solid rgba(239,68,68,0.35); border-radius: 16px; padding: 0.85rem 1rem; margin-bottom: 0.85rem;
        }
        .coach-avatar {
            width: 42px; height: 42px; border-radius: 14px;
            background: linear-gradient(135deg, #ef4444, #991b1b);
            display: flex; align-items: center; justify-content: center; font-size: 1.25rem; font-weight: 900;
            box-shadow: 0 4px 15px rgba(239,68,68,0.4); flex-shrink: 0;
        }
        .chat-stream {
            max-height: 44vh; overflow-y: auto; display: flex; flex-direction: column; gap: 0.75rem;
            padding: 0.2rem 0.1rem 0.8rem; margin-bottom: 0.6rem;
        }
        .chat-bubble-ai {
            align-self: flex-start; max-width: 92%;
            background: rgba(30, 30, 36, 0.95); border: 1px solid rgba(255,255,255,0.08);
            border-left: 3px solid var(--accent-red);
            padding: 0.85rem 1rem; border-radius: 4px 16px 16px 16px;
            font-size: 0.86rem; line-height: 1.5; color: #f4f4f5;
            box-shadow: 0 6px 18px rgba(0,0,0,0.35);
        }
        .chat-bubble-user {
            align-self: flex-end; max-width: 82%;
            background: linear-gradient(135deg, #ef4444, #b91c1c);
            padding: 0.7rem 1rem; border-radius: 16px 16px 4px 16px;
            font-size: 0.86rem; font-weight: 600; color: #fff;
            box-shadow: 0 4px 14px rgba(239,68,68,0.3);
        }
        .quick-chips-row { display: flex; gap: 0.45rem; overflow-x: auto; padding-bottom: 0.6rem; margin-bottom: 0.5rem; }
        .quick-chips-row::-webkit-scrollbar { display: none; }
        .q-chip {
            white-space: nowrap; background: var(--card-inner); border: 1px solid var(--border);
            color: #e4e4e7; font-size: 0.75rem; font-weight: 600; padding: 0.42rem 0.8rem;
            border-radius: 20px; cursor: pointer; flex-shrink: 0;
        }
        .typing-dots span {
            display: inline-block; width: 6px; height: 6px; background: var(--accent-red);
            border-radius: 50%; margin-right: 4px; animation: blink 1.2s infinite;
        }
        .typing-dots span:nth-child(2) { animation-delay: 0.2s; }
        .typing-dots span:nth-child(3) { animation-delay: 0.4s; }
        @keyframes blink { 0%, 80%, 100% { opacity: 0.2; } 40% { opacity: 1; } }

        .spinner {
            display: none; margin: 1rem auto; width: 32px; height: 32px;
            border: 3px solid #27272a; border-top-color: var(--accent-red); border-radius: 50%;
            animation: spin 0.8s linear infinite;
        }
        @keyframes spin { to { transform: rotate(360deg); } }

        /* Footer Credit */
        .app-footer { text-align: center; padding: 1.2rem 1rem 0.5rem; font-size: 0.78rem; color: var(--text-muted); }
        .app-footer a {
            display: inline-flex; align-items: center; gap: 0.4rem; color: #fff; text-decoration: none;
            font-weight: 700; background: var(--card-bg); border: 1px solid var(--border);
        px; overflow: hidden; }
        .m-fill { height: 100%; width: 0%; transition: width 0.4s ease; }

        /* EATEN HERO CARD (RED/BLACK GRADIENT VERSION OF SCREENSHOT) */
        .eaten-hero-card {
            background: linear-gradient(180deg, #991b1b 0%, #450a0a 100%);
            border: 1px solid rgba(239, 68, 68, 0.45);
            border-radius: 22px; padding: 1.4rem 1.2rem; text-align: center; margin-bottom: 0.8rem;
            position: relative; overflow: hidden;
        }
        .eaten-hero-card::after {
            content: ''; position: absolute; bottom: 0; left: -10%; width: 120%; height: 52%;
            background: rgba(9, 9, 11, 0.38); border-radius: 50% 50% 0 0; pointer-events: none;
        }
        .log-now-btn {
            position: relative; z-index: 2;
            background: #09090b; color: #fff; border: 1px solid rgba(255,255,255,0.12);
            width: 82%; max-width: 260px; padding: 0.85rem 1.2rem;
            border-radius: 30px; font-size: 0.95rem; font-weight: 800; cursor: pointer;
            box-shadow: 0 8px 20px rgba(0,0,0,0.45); transition: transform 0.12s;
        }
        .log-now-btn:active { transform: scale(0.97); }

        /* BURNED WORKOUT BUTTON (LIKE + Add Workout IN SCREENSHOT) */
        .workout-wide-btn {
            width: 100%; background: rgba(239, 68, 68, 0.14); border: 1px solid rgba(239, 68, 68, 0.35);
            color: var(--accent-red); padding: 0.8rem; border-radius: 24px;
            font-size: 0.88rem; font-weight: 800; cursor: pointer; margin-top: 0.9rem;
        }
        .workout-wide-btn:active { background: rgba(239, 68, 68, 0.25); }

        /* WATER GLASSES (MATCHING SCREENSHOT WHITE CUPS + RED ACCENT) */
        .cups-grid { display: grid; grid-template-columns: repeat(8, 1fr); gap: 0.45rem; margin: 1rem 0 0.8rem; }
        .water-cup {
            height: 42px; background: #e4e4e7; border-radius: 3px 3px 8px 8px;
            display: flex; align-items: center; justify-content: center;
            color: var(--accent-red); font-weight: 900; font-size: 1.05rem; cursor: pointer;
            transition: transform 0.15s, background 0.2s;
        }
        .water-cup.filled { background: var(--accent-red); color: #fff; box-shadow: 0 4px 12px rgba(239,68,68,0.4); }
        .water-cup:active { transform: scale(0.92); }

        /* WEIGHT CARD & + Update Weight PILL */
        .update-weight-pill {
            background: rgba(239, 68, 68, 0.16); border: 1px solid rgba(239, 68, 68, 0.4);
            color: var(--accent-red); padding: 0.55rem 1rem; border-radius: 22px;
            font-size: 0.84rem; font-weight: 800; cursor: pointer;
        }

        /* Transformation Mini Calendar */
        .cal-timeline-box {
            background: var(--card-inner); border: 1px solid var(--border);
            border-radius: 14px; padding: 0.9rem; margin-top: 0.9rem;
        }
        .mini-cal-grid { display: grid; grid-template-columns: repeat(7, 1fr); gap: 0.28rem; margin-top: 0.65rem; text-align: center; }
        .mc-head { font-size: 0.65rem; color: var(--text-muted); font-weight: 700; }
        .mc-day {
            font-size: 0.72rem; padding: 0.32rem 0; border-radius: 7px;
            background: rgba(255,255,255,0.03); color: var(--text-muted); font-weight: 600;
        }
        .mc-day.today { border: 1px solid #fff; color: #fff; font-weight: 800; }
        .mc-day.target { background: var(--accent-red); color: #fff; font-weight: 900; box-shadow: 0 2px 10px rgba(239,68,68,0.5); }

        /* Buttons & Meal Rows */
        .btn-3d {
            background: var(--accent-red); color: #fff; border: none; width: 100%; padding: 0.9rem;
            border-radius: 14px; font-size: 0.95rem; font-weight: 800; cursor: pointer;
            box-shadow: 0 4px 0 var(--accent-red-dark); transition: transform 0.1s, box-shadow 0.1s;
            display: inline-flex; align-items: center; justify-content: center; gap: 0.5rem;
        }
        .btn-3d:active { transform: translateY(4px); box-shadow: 0 0 0 var(--accent-red-dark); }
        .meal-row {
            display: flex; justify-content: space-between; align-items: center; gap: 0.6rem;
            padding: 0.8rem 0; border-bottom: 1px solid var(--border);
        }
        .meal-row:last-child { border-bottom: none; }
        .qty-stepper {
            display: inline-flex; align-items: center; gap: 0.45rem;
            background: var(--card-inner); border: 1px solid var(--border);
            border-radius: 20px; padding: 0.2rem 0.45rem; margin-top: 0.35rem;
        }
        .qty-step-btn {
            width: 24px; height: 24px; border-radius: 50%; border: none;
            background: #27272a; color: #fff; font-weight: 800; font-size: 0.95rem;
            cursor: pointer; display: flex; align-items: center; justify-content: center;
        }
        .qty-step-btn:active { background: var(--accent-red); }

        /* Views */
        .view-section { display: none; }
        .view-section.active { display: block; }

        /* 5-ITEM BOTTOM NAVIGATION BAR (MATCHING SCREENSHOT) */
        .bottom-nav {
            position: fixed; bottom: 0; left: 0; width: 100%; height: 68px;
            background: #0d0d10; border-top: 1px solid var(--border);
            display: flex; justify-content: space-around; align-items: center; z-index: 90;
        }
        .nav-btn {
            display: flex; flex-direction: column; align-items: center; gap: 0.25rem;
            color: var(--text-muted); text-decoration: none; font-size: 0.7rem; font-weight: 600; width: 62px;
        }
        .nav-btn.active { color: var(--accent-red); }
        .cam-fab {
            width: 58px; height: 58px; background: var(--accent-red); border-radius: 50%;
            display: flex; align-items: center; justify-content: center; color: #fff;
            margin-top: -26px; box-shadow: 0 6px 20px rgba(239, 68, 68, 0.45);
            border: 4px solid var(--bg-dark); cursor: pointer;
        }

        /* MODALS & SHEETS */
        .modal {
            display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%;
            background: rgba(0,0,0,0.85); backdrop-filter: blur(6px); z-index: 200; align-items: flex-end; justify-content: center;
        }
        .modal-sheet {
            background: var(--card-bg); border-top: 1px solid var(--border); width: 100%; max-width: 540px;
            border-radius: 26px 26px 0 0; padding: 1.3rem 1.2rem 1.8rem; max-height: 90vh; overflow-y: auto;
        }
        .search-pill {
            background: var(--bg-dark); border: 1px solid var(--border); border-radius: 24px;
            padding: 0.75rem 1rem; display: flex; align-items: center; gap: 0.6rem; margin-bottom: 1rem;
        }
        .search-pill input { background: none; border: none; color: #fff; outline: none; width: 100%; font-size: 0.92rem; }
        .sheet-tabs {
            display: flex; gap: 1.1rem; border-bottom: 1px solid var(--border);
            padding-bottom: 0.6rem; margin-bottom: 1rem; font-size: 0.85rem; font-weight: 700;
        }
        .s-tab { color: var(--text-muted); cursor: pointer; padding-bottom: 0.3rem; }
        .s-tab.active { color: var(--accent-red); border-bottom: 2px solid var(--accent-red); }

        .action-cards-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.55rem; margin-bottom: 1.1rem; }
        .act-card {
            border-radius: 14px; padding: 0.85rem 0.3rem; text-align: center; cursor: pointer;
            display: flex; flex-direction: column; align-items: center; gap: 0.45rem;
            font-size: 0.74rem; font-weight: 700; color: #fff; border: 1px solid rgba(255,255,255,0.06);
        }
        .act-scan { background: #33291a; }
        .act-barcode { background: #193125; }
        .act-say { background: #1c2235; }
        .act-quick { background: #322325; }

        .food-preset-row {
            display: flex; justify-content: space-between; align-items: center; gap: 0.6rem;
            background: var(--card-inner); border: 1px solid var(--border);
            padding: 0.75rem 0.9rem; border-radius: 14px; margin-bottom: 0.6rem;
        }
        .plus-circle {
            width: 34px; height: 34px; border-radius: 50%; background: #27272a; color: var(--accent-red);
            border: 1px solid var(--border); font-size: 1.25rem; font-weight: 700;
            display: flex; align-items: center; justify-content: center; cursor: pointer; flex-shrink: 0;
        }

        /* COOL AI COACH CHAT UI */
        .coach-header-card {
            display: flex; align-items: center; gap: 0.75rem;
            background: linear-gradient(135deg, #241012, #18181c);
            border: 1px solid rgba(239,68,68,0.35); border-radius: 16px; padding: 0.85rem 1rem; margin-bottom: 0.85rem;
        }
        .coach-avatar {
            width: 42px; height: 42px; border-radius: 14px;
            background: linear-gradient(135deg, #ef4444, #991b1b);
            display: flex; align-items: center; justify-content: center; font-size: 1.25rem; font-weight: 900;
            box-shadow: 0 4px 15px rgba(239,68,68,0.4); flex-shrink: 0;
        }
        .chat-stream {
            max-height: 44vh; overflow-y: auto; display: flex; flex-direction: column; gap: 0.75rem;
            padding: 0.2rem 0.1rem 0.8rem; margin-bottom: 0.6rem;
        }
        .chat-bubble-ai {
            align-self: flex-start; max-width: 92%;
            background: rgba(30, 30, 36, 0.95); border: 1px solid rgba(255,255,255,0.08);
            border-left: 3px solid var(--accent-red);
            padding: 0.85rem 1rem; border-radius: 4px 16px 16px 16px;
            font-size: 0.86rem; line-height: 1.5; color: #f4f4f5;
            box-shadow: 0 6px 18px rgba(0,0,0,0.35);
        }
        .chat-bubble-user {
            align-self: flex-end; max-width: 82%;
            background: linear-gradient(135deg, #ef4444, #b91c1c);
            padding: 0.7rem 1rem; border-radius: 16px 16px 4px 16px;
            foform 0.1s, box-shadow 0.1s;
            display: inline-flex; align-items: center; justify-content: center; gap: 0.5rem;
        }
        .btn-3d:active { transform: translateY(4px); box-shadow: 0 0 0 var(--accent-red-dark); }
        .btn-dark {
            background: var(--card-inner); color: #fff; border: 1px solid var(--border);
            width: 100%; padding: 0.75rem; border-radius: 12px; font-weight: 700;
            font-size: 0.85rem; cursor: pointer; margin-top: 0.6rem;
        }

        /* Meal Rows & Quantity Controls */
        .meal-row {
            display: flex; justify-content: space-between; align-items: center; gap: 0.6rem;
            padding: 0.85rem 0; border-bottom: 1px solid var(--border);
        }
        .meal-row:last-child { border-bottom: none; }
        .qty-stepper {
            display: inline-flex; align-items: center; gap: 0.45rem;
            background: var(--card-inner); border: 1px solid var(--border);
            border-radius: 20px; padding: 0.2rem 0.45rem; margin-top: 0.35rem;
        }
        .qty-step-btn {
            width: 24px; height: 24px; border-radius: 50%; border: none;
            background: #27272a; color: #fff; font-weight: 800; font-size: 0.95rem;
            cursor: pointer; display: flex; align-items: center; justify-content: center;
        }
        .qty-step-btn:active { background: var(--accent-red); }

        /* Water Cups */
        .cups-grid { display: grid; grid-template-columns: repeat(8, 1fr); gap: 0.4rem; margin: 0.8rem 0; }
        .water-cup {
            height: 36px; background: var(--card-inner); border: 1px solid var(--border);
            border-radius: 4px 4px 8px 8px; display: flex; align-items: center; justify-content: center;
            color: var(--accent-red); font-weight: 800; cursor: pointer;
        }
        .water-cup.filled { background: var(--accent-red); color: #fff; border-color: var(--accent-red); }

        /* Transformation Timeline & Mini Calendar */
        .cal-timeline-box {
            background: linear-gradient(145deg, #16161a, #1d1315);
            border: 1px solid rgba(239,68,68,0.3); border-radius: 16px; padding: 1rem; margin-top: 0.8rem;
        }
        .mini-cal-grid {
            display: grid; grid-template-columns: repeat(7, 1fr); gap: 0.3rem; margin-top: 0.7rem; text-align: center;
        }
        .mc-head { font-size: 0.65rem; color: var(--text-muted); font-weight: 700; }
        .mc-day {
            font-size: 0.72rem; padding: 0.35rem 0; border-radius: 8px;
            background: rgba(255,255,255,0.03); color: var(--text-muted); font-weight: 600;
        }
        .mc-day.today { border: 1px solid #fff; color: #fff; font-weight: 800; }
        .mc-day.target { background: var(--accent-red); color: #fff; font-weight: 900; box-shadow: 0 2px 10px rgba(239,68,68,0.5); }

        /* Views */
        .view-section { display: none; }
        .view-section.active { display: block; }

        /* Bottom Nav + Center Camera FAB */
        .bottom-nav {
            position: fixed; bottom: 0; left: 0; width: 100%; height: 68px;
            background: #0d0d10; border-top: 1px solid var(--border);
            display: flex; justify-content: space-around; align-items: center; z-index: 90;
        }
        .nav-btn {
            display: flex; flex-direction: column; align-items: center; gap: 0.25rem;
            color: var(--text-muted); text-decoration: none; font-size: 0.72rem; font-weight: 600; width: 70px;
        }
        .nav-btn.active { color: var(--accent-red); }
        .cam-fab {
            width: 58px; height: 58px; background: var(--accent-red); border-radius: 50%;
            display: flex; align-items: center; justify-content: center; color: #fff;
            margin-top: -26px; box-shadow: 0 6px 20px rgba(239, 68, 68, 0.45);
            border: 4px solid var(--bg-dark); cursor: pointer;
        }

        /* MODALS & SHEETS */
        .modal {
            display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%;
            background: rgba(0,0,0,0.85); backdrop-filter: blur(6px); z-index: 200; align-items: flex-end; justify-content: center;
        }
        .modal-sheet {
            background: var(--card-bg); border-top: 1px solid var(--border); width: 100%; max-width: 540px;
            border-radius: 26px 26px 0 0; padding: 1.3rem 1.2rem 1.8rem; max-height: 90vh; overflow-y: auto;
        }
        .search-pill {
            background: var(--bg-dark); border: 1px solid var(--border); border-radius: 24px;
            padding: 0.75rem 1rem; display: flex; align-items: center; gap: 0.6rem; margin-bottom: 1rem;
        }
        .search-pill input { background: none; border: none; color: #fff; outline: none; width: 100%; font-size: 0.92rem; }
        .sheet-tabs {
            display: flex; gap: 1.1rem; border-bottom: 1px solid var(--border);
            padding-bottom: 0.6rem; margin-bottom: 1rem; font-size: 0.85rem; font-weight: 700;
        }
        .s-tab { color: var(--text-muted); cursor: pointer; padding-bottom: 0.3rem; }
        .s-tab.active { color: var(--accent-red); border-bottom: 2px solid var(--accent-red); }

        .action-cards-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.55rem; margin-bottom: 1.1rem; }
        .act-card {
            border-radius: 14px; padding: 0.85rem 0.3rem; text-align: center; cursor: pointer;
            display: flex; flex-direction: column; align-items: center; gap: 0.45rem;
            font-size: 0.74rem; font-weight: 700; color: #fff; border: 1px solid rgba(255,255,255,0.06);
        }
        .act-scan { background: #33291a; }
        .act-barcode { background: #193125; }
        .act-say { background: #1c2235; }
        .act-quick { background: #322325; }

        .food-preset-row {
            display: flex; justify-content: space-between; align-items: center; gap: 0.6rem;
            background: var(--card-inner); border: 1px solid var(--border);
            padding: 0.75rem 0.9rem; border-radius: 14px; margin-bottom: 0.6rem;
        }
        .plus-circle {
            width: 34px; height: 34px; border-radius: 50%; background: #27272a; color: var(--accent-red);
            border: 1px solid var(--border); font-size: 1.25rem; font-weight: 700;
            display: flex; align-items: center; justify-content: center; cursor: pointer; flex-shrink: 0;
        }

        /* COOL AI COACH CHAT UI */
        .coach-header-card {
            display: flex; align-items: center; gap: 0.75rem;
            background: linear-gradient(135deg, #241012, #18181c);
            border: 1px solid rgba(239,68,68,0.35); border-radius: 16px; padding: 0.85rem 1rem; margin-bottom: 0.85rem;
        }
        .coach-avatar {
            width: 42px; height: 42px; border-radius: 14px;
            background: linear-gradient(135deg, #ef4444, #991b1b);
            display: flex; align-items: center; justify-content: center; font-size: 1.25rem; font-weight: 900;
            box-shadow: 0 4px 15px rgba(239,68,68,0.4); flex-shrink: 0;
        }
        .chat-stream {
            max-height: 44vh; overflow-y: auto; display: flex; flex-direction: column; gap: 0.75rem;
            padding: 0.2rem 0.1rem 0.8rem; margin-bottom: 0.6rem;
        }
        .chat-bubble-ai {
            align-self: flex-start; max-width: 92%;
            background: rgba(30, 30, 36, 0.95); border: 1px solid rgba(255,255,255,0.08);
            border-left: 3px solid var(--accent-red);
            padding: 0.85rem 1rem; border-radius: 4px 16px 16px 16px;
            font-size: 0.86rem; line-height: 1.5; color: #f4f4f5;
            box-shadow: 0 6px 18px rgba(0,0,0,0.35);
        }
        .chat-bubble-user {
            align-self: flex-end; max-width: 82%;
            background: linear-gradient(135deg, #ef4444, #b91c1c);
            padding: 0.7rem 1rem; border-radius: 16px 16px 4px 16px;
            font-size: 0.86rem; font-weight: 600; color: #fff;
            box-shadow: 0 4px 14px rgba(239,68,68,0.3);
        }
        .quick-chips-row {
            display: flex; gap: 0.45rem; overflow-x: auto; padding-bottom: 0.6rem; margin-bottom: 0.5rem;
        }
        .quick-chips-row::-webkit-scrollbar { display: none; }
        .q-chip {
            white-space: nowrap; background: var(--card-inner); border: 1px solid var(--border);
            color: #e4e4e7; font-size: 0.75rem; font-weight: 600; padding: 0.42rem 0.8rem;
            border-radius: 20px; cursor: pointer; flex-shrink: 0;
        }
        .q-chip:active { border-color: var(--accent-red); color: #fff; }
        .typing-dots span {
            display: inline-block; width: 6px; height: 6px; background: var(--accent-red);
            border-radius: 50%; margin-right: 4px; animation: blink 1.2s infinite;
        }
        .typing-dots span:nth-child(2) { animation-delay: 0.2s; }
        .typing-dots span:nth-child(3) { animation-delay: 0.4s; }
        @keyframes blink { 0%, 80%, 100% { opacity: 0.2; } 40% { opacity: 1; } }

        .spinner {
            display: none; margin: 1rem auto; width: 32px; height: 32px;
            border: 3px solid #27272a; border-top-color: var(--accent-red); border-radius: 50%;
            animation: spin 0.8s linear infinite;
        }
        @keyframes spin { to { transform: rotate(360deg); } }

        /* Footer Credit */
        .app-footer {
            text-align: center; padding: 1.2rem 1rem 0.5rem; font-size: 0.78rem; color: var(--text-muted);
        }
        .app-footer a {
            display: inline-flex; align-items: center; gap: 0.4rem; color: #fff; text-decoration: none;
            font-weight: 700; background: var(--card-bg); border: 1px solid var(--border);
            padding: 0.4rem 0.85rem; border-radius: 20px;
        }
    </style>
</head>
<body>

    <!-- SMOOTH INTRO SPLASH SCREEN -->
    <div id="splashScreen">
        <div class="splash-logo-box">PSH</div>
        <div style="font-size:1.35rem; font-weight:900; margin-top:: 90;
        }
        .nav-btn {
            display: flex; flex-direction: column; align-items: center; gap: 0.25rem;
            color: var(--text-muted); text-decoration: none; font-size: 0.72rem; font-weight: 600; width: 70px;
        }
        .nav-btn.active { color: var(--accent-red); }
        .cam-fab {
            width: 58px; height: 58px; background: var(--accent-red); border-radius: 50%;
            display: flex; align-items: center; justify-content: center; color: #fff;
            margin-top: -26px; box-shadow: 0 6px 20px rgba(239, 68, 68, 0.45);
            border: 4px solid var(--bg-dark); cursor: pointer;
        }

        /* FOOD LOGGER BOTTOM SHEET */
        .modal {
            display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%;
            background: rgba(0,0,0,0.85); z-index: 200; align-items: flex-end; justify-content: center;
        }
        .modal-sheet {
            background: var(--card-bg); border-top: 1px solid var(--border); width: 100%; max-width: 540px;
            border-radius: 26px 26px 0 0; padding: 1.3rem 1.2rem 1.8rem; max-height: 88vh; overflow-y: auto;
        }
        .search-pill {
            background: var(--bg-dark); border: 1px solid var(--border); border-radius: 24px;
            padding: 0.75rem 1rem; display: flex; align-items: center; gap: 0.6rem; margin-bottom: 1rem;
        }
        .search-pill input {
            background: none; border: none; color: #fff; outline: none; width: 100%; font-size: 0.92rem;
        }
        .sheet-tabs {
            display: flex; gap: 1.1rem; border-bottom: 1px solid var(--border);
            padding-bottom: 0.6rem; margin-bottom: 1rem; font-size: 0.85rem; font-weight: 700;
        }
        .s-tab { color: var(--text-muted); cursor: pointer; padding-bottom: 0.3rem; }
        .s-tab.active { color: var(--accent-red); border-bottom: 2px solid var(--accent-red); }

        .action-cards-grid {
            display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.55rem; margin-bottom: 1.1rem;
        }
        .act-card {
            border-radius: 14px; padding: 0.85rem 0.3rem; text-align: center; cursor: pointer;
            display: flex; flex-direction: column; align-items: center; gap: 0.45rem;
            font-size: 0.74rem; font-weight: 700; color: #fff; border: 1px solid rgba(255,255,255,0.06);
            transition: transform 0.1s;
        }
        .act-card:active { transform: scale(0.95); }
        .act-scan { background: #33291a; }
        .act-barcode { background: #193125; }
        .act-say { background: #1c2235; }
        .act-quick { background: #322325; }

        .food-preset-row {
            display: flex; justify-content: space-between; align-items: center; gap: 0.6rem;
            background: var(--card-inner); border: 1px solid var(--border);
            padding: 0.75rem 0.9rem; border-radius: 14px; margin-bottom: 0.6rem;
        }
        .plus-circle {
            width: 34px; height: 34px; border-radius: 50%; background: #27272a; color: var(--accent-red);
            border: 1px solid var(--border); font-size: 1.25rem; font-weight: 700;
            display: flex; align-items: center; justify-content: center; cursor: pointer; flex-shrink: 0;
        }
        .plus-circle:active { background: var(--accent-red); color: #fff; }

        .mult-chip {
            background: var(--card-inner); border: 1px solid var(--border); color: #fff;
            padding: 0.35rem 0.65rem; border-radius: 10px; font-size: 0.78rem; font-weight: 700; cursor: pointer;
        }
        .mult-chip.active { background: var(--accent-red); border-color: var(--accent-red); }

        .spinner {
            display: none; margin: 1rem auto; width: 32px; height: 32px;
            border: 3px solid #27272a; border-top-color: var(--accent-red); border-radius: 50%;
            animation: spin 0.8s linear infinite;
        }
        @keyframes spin { to { transform: rotate(360deg); } }
    </style>
</head>
<body>

    <div id="toast" class="toast">Saved!</div>
    <input type="file" id="cameraInput" accept="image/*" capture="environment" style="display:none;" onchange="scanMealPhoto(event)">

    <!-- FIRST-TIME ONBOARDING SCREEN -->
    <div id="onboardingScreen">
        <div class="ob-box">
            <div style="display:flex; align-items:center; gap:0.5rem; margin-bottom:0.5rem;">
                <span class="brand-badge">PSH</span>
                <span style="font-size:0.78rem; font-weight:700; color:var(--accent-red); text-transform:uppercase;">Profile Setup</span>
            </div>
            <h2 style="font-size:1.35rem; font-weight:800; margin-bottom:0.3rem;">Calculate Your BMI & Targets</h2>
            <p style="font-size:0.82rem; color:var(--text-muted); margin-bottom:1.2rem;">Enter your height and weight to calculate your BMI and daily calorie budget.</p>

            <label class="ob-label">Height (cm)</label>
            <input type="number" id="obHeight" class="ob-input" placeholder="e.g. 175" oninput="calcLiveBMI()">

            <label class="ob-label">Current Weight (kg)</label>
            <input type="number" id="obWeight" class="ob-input" placeholder="e.g. 70" oninput="calcLiveBMI()">

            <div class="bmi-preview" id="obBmiBox" style="display:none;">
                <div style="font-size:0.75rem; color:var(--text-muted);">YOUR CALCULATED BMI</div>
                <div style="font-size:1.8rem; font-weight:800; color:var(--accent-red); margin:0.2rem 0;" id="obBmiVal">0.0</div>
                <div style="font-size:0.82rem; font-weight:700;" id="obBmiStatus">Healthy Weight</div>
            </div>

            <label class="ob-label">Goal Weight (kg)</label>
            <input type="number" id="obGoalWeight" class="ob-input" placeholder="e.g. 74">

            <button class="btn-3d" onclick="finishOnboarding()">Start Tracking &rarr;</button>
        </div>
    </div>

    <!-- TOP BAR -->
    <div class="top-bar">
        <div class="brand" onclick="switchPage('trackerView', document.getElementById('navTracker'))">
            <span class="brand-badge">PSH</span>
            <span>PSH <span style="color:var(--accent-red);">Diet</span></span>
        </div>
        <button class="ai-coach-pill" onclick="openCoachModal()">
            <span style="color:var(--accent-red);">✦</span> AI Coach
        </button>
    </div>

    <!-- ==================== 1. TRACKER VIEW ==================== -->
    <div id="trackerView" class="view-section active">
        
        <!-- 7-Day Capsule Date Strip -->
        <div class="week-strip" id="weekStrip"></div>

        <div class="container">
            <div class="sec-head" style="margin-top:0.2rem;">
                <h2 class="sec-title">Daily Budget</h2>
                <span style="font-size:0.78rem; color:var(--text-muted);" id="selectedDateLabel"></span>
            </div>

            <!-- Calorie & Macro Card -->
            <div class="card" style="text-align:center;">
                <div class="budget-row">
                    <div class="side-stat">
                        <div style="font-size:0.75rem; color:var(--text-muted);">Eaten</div>
                        <div class="side-stat-val" id="eatenVal">0</div>
                        <div style="font-size:0.7rem; color:var(--text-muted);">kcal</div>
                    </div>

                    <div class="gauge-wrap">
                        <div class="gauge-arc"></div>
                        <div class="gauge-center">
                            <div style="font-size:0.75rem; color:var(--text-muted);">Remaining</div>
                            <div style="font-size:2rem; font-weight:800; line-height:1.1;" id="remVal">0</div>
                            <div style="font-size:0.72rem; color:var(--text-muted);">kcal</div>
                        </div>
                    </div>

                    <div class="side-stat">
                        <div style="font-size:0.75rem; color:var(--text-muted);">Burned</div>
                        <div class="side-stat-val" id="burnedVal">0</div>
                        <div style="font-size:0.7rem; color:var(--text-muted);">kcal</div>
                    </div>
                </div>

                <div class="goal-pill" onclick="openProfileEdit()">Daily Goal: <span id="goalCalText">0</span> kcal &rsaquo;</div>

                <div class="macro-row">
                    <div>
                        <div class="m-title">Carbs</div>
                        <div class="m-nums"><span id="carbVal">0</span> / <span id="carbGoalText">0</span>g</div>
                        <div class="m-bar"><div class="m-fill" id="carbBar" style="background:#f59e0b;"></div></div>
                    </div>
                    <div>
                        <div class="m-title">Protein</div>
                        <div class="m-nums"><span id="protVal">0</span> / <span id="protGoalText">0</span>g</div>
                        <div class="m-bar"><div class="m-fill" id="protBar" style="background:#ef4444;"></div></div>
                    </div>
                    <div>
                        <div class="m-title">Fats</div>
                        <div class="m-nums"><span id="fatVal">0</span> / <span id="fatGoalText">0</span>g</div>
                        <div class="m-bar"><div class="m-fill" id="fatBar" style="background:#3b82f6;"></div></div>
                    </div>
                </div>
            </div>

            <!-- Primary Food Scanner & Log Box -->
            <div class="scan-hero">
                <h3 style="font-size:1.1rem; font-weight:800; margin-bottom:0.3rem;">Scan or Log Your Meal</h3>
                <p style="font-size:0.8rem; color:var(--text-muted); margin-bottom:1rem;">Snap a food photo, search any food, or adjust serving quantities</p>
                <button class="btn-3d" onclick="document.getElementById('cameraInput').click()">
                    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"></path><circle cx="12" cy="13" r="4"></circle></svg>
                    Scan Food Photo
                </button>
                <button class="btn-dark" onclick="openFoodLoggerSheet('forYou')">+ Search, Say Food or Quick Log</button>
            </div>

            <!-- Meals Log for Selected Day -->
            <div class="sec-head">
                <h2 class="sec-title">Logged Meals</h2>
                <span class="sec-more" onclick="switchPage('historyView', document.getElementById('navHistory'))">Full History &rsaquo;</span>
            </div>
            <div class="card">
                <div id="todayMealsList">
                    <p style="font-size:0.82rem; color:var(--text-muted); text-align:center; padding:0.8rem 0;">0 meals logged for this day.</p>
                </div>
            </div>

            <!-- Activity & Water -->
            <div class="card">
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.8rem;">
                    <div>
                        <div style="font-size:0.75rem; color:var(--text-muted);">WORKOUT BURNED</div>
                        <div style="font-size:1.25rem; font-weight:800;"><span id="burnedCardVal">0</span> kcal</div>
                    </div>
                    <button onclick="openWorkoutModal()" style="background:var(--card-inner); border:1px solid var(--border); color:#fff; padding:0.5rem 0.9rem; border-radius:20px; font-weight:700; font-size:0.8rem; cursor:pointer;">+ Add Burned</button>
                </div>
                <div style="border-top:1px solid var(--border); padding-top:0.8rem;">
                    <div style="display:flex; justify-content:space-between; font-size:0.8rem;">
                        <span style="color:var(--text-muted);">WATER INTAKE</span>
                        <strong><span id="waterVal">0</span> / 8 Glasses</strong>
                    </div>
                    <div class="cups-grid" id="cupsGrid"></div>
                </div>
            </div>

            <!-- Weight & BMI Summary -->
            <div class="card">
                <div style="display:flex; justify-content:space-between; align-items:center;">
                    <div>
                        <div style="font-size:0.75rem; color:var(--text-muted);">CURRENT WEIGHT</div>
                        <div style="font-size:1.4rem; font-weight:800;"><span id="curWeightVal">0</span> kg <span style="font-size:0.8rem; color:var(--accent-red); font-weight:700;">(BMI: <span id="bmiSmallVal">0</span>)</span></div>
                        <div style="font-size:0.78rem; color:var(--text-muted); margin-top:0.2rem;">Goal Weight: <strong style="color:#fff;" id="goalWeightVal">0</strong> kg</div>
                    </div>
                    <button onclick="openProfileEdit()" style="background:var(--card-inner); border:1px solid var(--border); color:#fff; padding:0.55rem 0.9rem; border-radius:20px; font-weight:700; font-size:0.8rem; cursor:pointer;">Update</button>
                </div>
            </div>
        </div>
    </div>

    <!-- ==================== 2. HISTORY VIEW ==================== -->
    <div id="historyView" class="view-section">
        <div class="container">
            <div class="sec-head" style="margin-top:0.2rem;">
                <h2 class="sec-title">Calorie & Macro History</h2>
                <span class="sec-more" onclick="clearAllHistory()">Reset All</span>
            </div>
            <p style="font-size:0.8rem; color:var(--text-muted); margin-bottom:1rem;">Everyday breakdown of your scanned and logged meals.</p>
            <div id="historyContainer"></div>
        </div>
    </div>

    <!-- BOTTOM NAVIGATION BAR -->
    <nav class="bottom-nav">
        <a href="javascript:void(0)" class="nav-btn active" id="navTracker" onclick="switchPage('trackerView', this)">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7"></rect><rect x="14" y="3" width="7" height="7"></rect><rect x="14" y="14" width="7" height="7"></rect><rect x="3" y="14" width="7" height="7"></rect></svg>
            <span>Tracker</span>
        </a>
        <div class="cam-fab" onclick="openFoodLoggerSheet('forYou')">
            <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><line x1="12" y1="5" x2="12" y2="19"></line><line x1="5" y1="12" x2="19" y2="12"></line></svg>
        </div>
        <a href="javascript:void(0)" class="nav-btn" id="navHistory" onclick="switchPage('historyView', this)">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><polyline points="12 6 12 12 16 14"></polyline></svg>
            <span>History</span>
        </a>
    </nav>

    <!-- FOOD LOGGER BOTTOM SHEET -->
    <div class="modal" id="foodSheetModal" onclick="if(event.target===this) closeFoodSheet()">
        <div class="modal-sheet">
            <div style="width:40px; height:4px; background:#3f3f46; border-radius:4px; margin:0 auto 1rem;"></div>
            
            <!-- Search Bar -->
            <div class="search-pill">
                <span style="color:var(--text-muted);">🔍</span>
                <input type="text" id="foodSearchInput" placeholder="Search any food (e.g. Aloo Paratha, Whey)..." oninput="filterFoodList()">
                <button id="clearSearchBtn" onclick="clearFoodSearch()" style="display:none; background:none; border:none; color:var(--text-muted); font-size:1.1rem; cursor:pointer;">&times;</button>
            </div>

            <!-- Sub-Tabs -->
            <div class="sheet-tabs">
                <div class="s-tab active" id="tabForYou" onclick="switchSheetTab('forYou')">👍 For You</div>
                <div class="s-tab" id="tabHistory" onclick="switchSheetTab('history')">History</div>
                <div class="s-tab" id="tabMyFood" onclick="switchSheetTab('myFood')">My Food</div>
                <div class="s-tab" id="tabQuick" onclick="switchSheetTab('quick')">Quick Log</div>
            </div>

            <!-- 4 Action Cards -->
            <div class="action-cards-grid">
                <div class="act-card act-scan" onclick="closeFoodSheet(); document.getElementById('cameraInput').click();">
                    <span style="font-size:1.3rem;">🍏</span>
                    <span>Scan food</span>
                </div>
                <div class="act-card act-barcode" onclick="switchSheetTab('barcode')">
                    <span style="font-size:1.3rem;">║▌║</span>
                    <span>Barcode</span>
                </div>
                <div class="act-card act-say" onclick="switchSheetTab('sayFood')">
                    <span style="font-size:1.3rem;">🎙️</span>
                    <span>Say Food</span>
                </div>
                <div class="act-card act-quick" onclick="switchSheetTab('quick')">
                    <span style="font-size:1.3rem;">⚡</span>
                    <span>Quick Log</span>
                </div>
            </div>

            <!-- Dynamic Content Area inside Bottom Sheet -->
            <div id="sheetDynamicContent"></div>
        </div>
    </div>

    <!-- MODAL FOR AI SCANNER RESULT, PORTION ADJUSTER & AI COACH -->
    <div class="modal" id="aiModal" onclick="if(event.target===this) closeModal()">
        <div class="modal-sheet">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:1rem;">
                <h3 id="modalTitle" style="font-size:1.1rem; font-weight:800;">PSH Diet Scanner</h3>
                <button onclick="closeModal()" style="background:none; border:none; color:#fff; font-size:1.5rem; cursor:pointer;">&times;</button>
            </div>
            <div class="spinner" id="modalLoader"></div>
            <div id="modalBody"></div>
        </div>
    </div>

    <script>
        const TODAY_KEY = new Date().toISOString().split('T')[0];
        let activeDateKey = TODAY_KEY;

        let userProfile = JSON.parse(localStorage.getItem('pshdiet_profile')) || null;
        let allHistory = JSON.parse(localStorage.getItem('pshdiet_history')) || {};
        let customFoods = JSON.parse(localStorage.getItem('pshdiet_custom_foods')) || [];

        const PRESET_FOODS = [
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

        function ensureDay(dateKey) {
            if (!allHistory[dateKey]) {
                allHistory[dateKey] = { burned: 0, waterCups: 0, meals: [] };
            }
        }
        ensureDay(activeDateKey);

        function saveState() {
            localStorage.setItem('pshdiet_profile', JSON.stringify(userProfile));
            localStorage.setItem('pshdiet_history', JSON.stringify(allHistory));
            localStorage.setItem('pshdiet_custom_foods', JSON.stringify(customFoods));
        }

        function showToast(msg) {
            let t = document.getElementById('toast');
            t.innerText = msg;
            t.classList.add('show');
            setTimeout(() => t.classList.remove('show'), 2500);
        }

        /* 7-DAY CAPSULE DATE STRIP */
        function renderWeekStrip() {
            const strip = document.getElementById('weekStrip');
            const days = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
            const now = new Date();
            const startOfWeek = new Date(now);
            startOfWeek.setDate(now.getDate() - now.getDay());

            let html = '';
            for (let i = 0; i < 7; i++) {
                let d = new Date(startOfWeek);
                d.setDate(startOfWeek.getDate() + i);
                let key = d.toISOString().split('T')[0];
                let isActive = (key === activeDateKey);

                html += `
                    <div class="day-pill ${isActive ? 'active' : ''}" onclick="selectDate('${key}')">
                        <span>${days[d.getDay()]}</span>
                        <div class="day-circle">${d.getDate()}</div>
                    </div>
                `;
            }
            strip.innerHTML = html;
            document.getElementById('selectedDateLabel').innerText = (activeDateKey === TODAY_KEY) ? 'Today' : activeDateKey;
        }

        function selectDate(key) {
            activeDateKey = key;
            ensureDay(activeDateKey);
            renderWeekStrip();
            renderAll();
        }

        /* ONBOARDING */
        function checkOnboarding() {
            if (!userProfile) {
                document.getElementById('onboardingScreen').style.display = 'block';
            } else {
                document.getElementById('onboardingScreen').style.display = 'none';
                renderWeekStrip();
                renderAll();
            }
        }

        function calcLiveBMI() {
            let h = Number(document.getElementById('obHeight').value);
            let w = Number(document.getElementById('obWeight').value);
            if (h > 80 && w > 20) {
                let hm = h / 100;
                let bmi = (w / (hm * hm)).toFixed(1);
                let status = 'Healthy Weight';
                if (bmi < 18.5) status = 'Underweight';
                else if (bmi >= 25 && bmi < 30) status = 'Overweight';
                else if (bmi >= 30) status = 'Obese';

                document.getElementById('obBmiBox').style.display = 'block';
                document.getElementById('obBmiVal').innerText = bmi;
                document.getElementById('obBmiStatus').innerText = status;
            }
        }

        function finishOnboarding() {
            let h = Number(document.getElementById('obHeight').value);
            let w = Number(document.getElementById('obWeight').value);
            let gw = Number(document.getElementById('obGoalWeight').value);

            if (!h || !w || !gw) {
                showToast('Please enter Height, Weight & Goal Weight');
                return;
            }

            let hm = h / 100;
            let bmi = Number((w / (hm * hm)).toFixed(1));
            let baseCal = Math.round(w * 33);
            if (gw > w) baseCal += 400;
            else if (gw < w) baseCal -= 400;

            let protGoal = Math.round(gw * 2.0);
            let fatGoal = Math.round((baseCal * 0.25) / 9);
            let carbGoal = Math.round((baseCal - (protGoal * 4) - (fatGoal * 9)) / 4);

            userProfile = {
                height: h,
                weight: w,
                goalWeight: gw,
                bmi: bmi,
                goalCal: baseCal,
                protGoal: protGoal,
                carbGoal: Math.max(50, carbGoal),
                fatGoal: fatGoal
            };

            saveState();
            document.getElementById('onboardingScreen').style.display = 'none';
            renderWeekStrip();
            renderAll();
            showToast('Profile & BMI saved!');
        }

        function openProfileEdit() {
            document.getElementById('obHeight').value = userProfile.height;
            document.getElementById('obWeight').value = userProfile.weight;
            document.getElementById('obGoalWeight').value = userProfile.goalWeight;
            calcLiveBMI();
            document.getElementById('onboardingScreen').style.display = 'block';
        }

        function switchPage(pageId, el) {
            document.querySelectorAll('.view-section').forEach(v => v.classList.remove('active'));
            document.getElementById(pageId).classList.add('active');
            document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));
            if (el) el.classList.add('active');
            if (pageId === 'historyView') renderHistoryPage();
            window.scrollTo(0, 0);
        }

        function renderAll() {
            if (!userProfile) return;
            ensureDay(activeDateKey);
            let day = allHistory[activeDateKey];

            let eaten = 0, carb = 0, prot = 0, fat = 0;
            day.meals.forEach(m => {
                let q = m.qty || 1;
                eaten += (m.baseCal !== undefined ? m.baseCal : m.calories) * q;
                carb += (m.baseCarb !== undefined ? m.baseCarb : m.carbs) * q;
                prot += (m.baseProt !== undefined ? m.baseProt : m.protein) * q;
                fat += (m.baseFat !== undefined ? m.baseFat : m.fats) * q;
            });

            let remaining = Math.max(0, (userProfile.goalCal + day.burned) - eaten);

            document.getElementById('eatenVal').innerText = Math.round(eaten);
            document.getElementById('burnedVal').innerText = day.burned;
            document.getElementById('burnedCardVal').innerText = day.burned;
            document.getElementById('remVal').innerText = Math.round(remaining);
            document.getElementById('goalCalText').innerText = userProfile.goalCal;

            document.getElementById('carbVal').innerText = Math.round(carb);
            document.getElementById('carbGoalText').innerText = userProfile.carbGoal;
            document.getElementById('protVal').innerText = Math.round(prot);
            document.getElementById('protGoalText').innerText = userProfile.protGoal;
            document.getElementById('fatVal').innerText = Math.round(fat);
            document.getElementById('fatGoalText').innerText = userProfile.fatGoal;

            document.getElementById('carbBar').style.width = Math.min(100, (carb / userProfile.carbGoal) * 100) + '%';
            document.getElementById('protBar').style.width = Math.min(100, (prot / userProfile.protGoal) * 100) + '%';
            document.getElementById('fatBar').style.width = Math.min(100, (fat / userProfile.fatGoal) * 100) + '%';

            let mList = document.getElementById('todayMealsList');
            if (day.meals.length === 0) {
                mList.innerHTML = '<p style="font-size:0.82rem; color:var(--text-muted); text-align:center; padding:0.8rem 0;">0 meals logged for this day.</p>';
            } else {
                mList.innerHTML = day.meals.map((m, i) => {
                    let q = m.qty || 1;
                    let bCal = m.baseCal !== undefined ? m.baseCal : m.calories;
                    let bProt = m.baseProt !== undefined ? m.baseProt : m.protein;
                    let bCarb = m.baseCarb !== undefined ? m.baseCarb : m.carbs;
                    let bFat = m.baseFat !== undefined ? m.baseFat : m.fats;

                    let curCal = Math.round(bCal * q);
                    let curProt = Math.round(bProt * q * 10) / 10;
                    let curCarb = Math.round(bCarb * q * 10) / 10;
                    let curFat = Math.round(bFat * q * 10) / 10;

                    return `
                    <div class="meal-row">
                        <div style="flex:1;">
                            <div style="font-weight:700; font-size:0.9rem;">${m.name}</div>
                            <div style="font-size:0.75rem; color:var(--text-muted); margin-top:0.15rem;">P: ${curProt}g • C: ${curCarb}g • F: ${curFat}g</div>
                            <div class="qty-stepper">
                                <button class="qty-step-btn" onclick="changeMealQty(${i}, -0.5)">-</button>
                                <span style="font-size:0.78rem; font-weight:800; min-width:32px; text-align:center;">${q}x</span>
                                <button class="qty-step-btn" onclick="changeMealQty(${i}, 0.5)">+</button>
                            </div>
                        </div>
                        <div style="display:flex; align-items:center; gap:0.6rem;">
                            <strong style="color:var(--accent-red); font-size:0.95rem;">${curCal} kcal</strong>
                            <button onclick="deleteMeal(${i})" style="background:none; border:none; color:var(--text-muted); font-size:1.25rem; cursor:pointer; padding:0.2rem;">&times;</button>
                        </div>
                    </div>
                `}).join('');
            }

            document.getElementById('waterVal').innerText = day.waterCups;
            let cupsHtml = '';
            for (let i = 0; i < 8; i++) {
                let filled = i < day.waterCups;
                cupsHtml += `<div class="water-cup ${filled ? 'filled' : ''}" onclick="setCups(${i+1})">${i === day.waterCups ? '+' : ''}</div>`;
            }
            document.getElementById('cupsGrid').innerHTML = cupsHtml;

            document.getElementById('curWeightVal').innerText = userProfile.weight;
            document.getElementById('goalWeightVal').innerText = userProfile.goalWeight;
            document.getElementById('bmiSmallVal').innerText = userProfile.bmi;
        }

        function changeMealQty(idx, delta) {
            let day = allHistory[activeDateKey];
            let m = day.meals[idx];
            if (m.baseCal === undefined) {
                m.baseCal = m.calories;
                m.baseProt = m.protein;
                m.baseCarb = m.carbs;
                m.baseFat = m.fats;
            }
            let nextQty = (m.qty || 1) + delta;
            if (nextQty <= 0) {
                day.meals.splice(idx, 1);
                showToast('Meal removed');
            } else {
                m.qty = nextQty;
                m.calories = Math.round(m.baseCal * nextQty);
                m.protein = Math.round(m.baseProt * nextQty * 10) / 10;
                m.carbs = Math.round(m.baseCarb * nextQty * 10) / 10;
                m.fats = Math.round(m.baseFat * nextQty * 10) / 10;
            }
            saveState();
            renderAll();
        }

        function setCups(n) {
            let day = allHistory[activeDateKey];
            day.waterCups = (day.waterCups === n) ? n - 1 : n;
            saveState();
            renderAll();
        }

        function deleteMeal(idx) {
            allHistory[activeDateKey].meals.splice(idx, 1);
            saveState();
            renderAll();
            showToast('Meal deleted');
        }

        function addMealToDay(mealObj, qty = 1) {
            ensureDay(activeDateKey);
            let bCal = Number(mealObj.calories || 0);
            let bProt = Number(mealObj.protein || 0);
            let bCarb = Number(mealObj.carbs || 0);
            let bFat = Number(mealObj.fats || 0);

            allHistory[activeDateKey].meals.push({
                name: mealObj.name,
                qty: qty,
                baseCal: bCal,
                baseProt: bProt,
                baseCarb: bCarb,
                baseFat: bFat,
                calories: Math.round(bCal * qty),
                protein: Math.round(bProt * qty * 10) / 10,
                carbs: Math.round(bCarb * qty * 10) / 10,
                fats: Math.round(bFat * qty * 10) / 10
            });
            saveState();
            renderAll();
            showToast(`Logged ${qty}x ${mealObj.name}!`);
        }

        /* FOOD LOGGER BOTTOM SHEET */
        function openFoodLoggerSheet(tab = 'forYou') {
            document.getElementById('foodSheetModal').style.display = 'flex';
            document.getElementById('foodSearchInput').value = '';
            document.getElementById('clearSearchBtn').style.display = 'none';
            switchSheetTab(tab);
        }

        function closeFoodSheet() {
            document.getElementById('foodSheetModal').style.display = 'none';
        }

        function clearFoodSearch() {
            document.getElementById('foodSearchInput').value = '';
            document.getElementById('clearSearchBtn').style.display = 'none';
            switchSheetTab('forYou');
        }

        function switchSheetTab(tab) {
            document.querySelectorAll('.s-tab').forEach(t => t.classList.remove('active'));
            if (tab === 'forYou') document.getElementById('tabForYou').classList.add('active');
            if (tab === 'history') document.getElementById('tabHistory').classList.add('active');
            if (tab === 'myFood') document.getElementById('tabMyFood').classList.add('active');
            if (tab === 'quick') document.getElementById('tabQuick').classList.add('active');

            const area = document.getElementById('sheetDynamicContent');

            if (tab === 'forYou') {
                renderPresetRows([...customFoods, ...PRESET_FOODS]);
            } else if (tab === 'myFood') {
                if (customFoods.length === 0) {
                    area.innerHTML = '<p style="font-size:0.82rem; color:var(--text-muted); text-align:center; padding:1rem 0;">No custom foods saved yet. Use Quick Log to create one!</p>';
                } else {
                    renderPresetRows(customFoods);
                }
            } else if (tab === 'history') {
                let past = [];
                Object.values(allHistory).forEach(d => d.meals.forEach(m => {
                    past.push({
                        name: m.name,
                        calories: m.baseCal || m.calories,
                        protein: m.baseProt || m.protein,
                        carbs: m.baseCarb || m.carbs,
                        fats: m.baseFat || m.fats
                    });
                }));
                if (past.length === 0) {
                    area.innerHTML = '<p style="font-size:0.82rem; color:var(--text-muted); text-align:center; padding:1rem 0;">No meal history yet.</p>';
                } else {
                    renderPresetRows(past.slice(-12).reverse());
                }
            } else if (tab === 'quick') {
                area.innerHTML = `
                    <div style="background:var(--card-inner); border:1px solid var(--border); padding:1rem; border-radius:16px;">
                        <div style="font-weight:800; font-size:0.95rem; margin-bottom:0.8rem;">⚡ Quick Log Custom Food</div>
                        <input type="text" id="qlName" class="ob-input" placeholder="Food Name (e.g. 4 Egg Whites + Oats)" style="margin-bottom:0.6rem;">
                        <div style="display:grid; grid-template-columns:1fr 1fr; gap:0.6rem;">
                            <input type="number" id="qlCal" class="ob-input" placeholder="Calories (kcal)" style="margin-bottom:0.6rem;">
                            <input type="number" id="qlProt" class="ob-input" placeholder="Protein (g)" style="margin-bottom:0.6rem;">
                            <input type="number" id="qlCarb" class="ob-input" placeholder="Carbs (g)" style="margin-bottom:0.6rem;">
                            <input type="number" id="qlFat" class="ob-input" placeholder="Fats (g)" style="margin-bottom:0.6rem;">
                        </div>
                        <div style="display:flex; align-items:center; justify-content:space-between; margin-bottom:0.8rem;">
                            <span style="font-size:0.82rem; color:var(--text-muted); font-weight:600;">Quantity / Servings:</span>
                            <input type="number" id="qlQty" value="1" step="0.5" min="0.5" style="width:80px; background:var(--bg-dark); border:1px solid var(--border); color:#fff; padding:0.45rem; border-radius:10px; text-align:center; font-weight:700;">
                        </div>
                        <button class="btn-3d" onclick="submitQuickLog()">+ Add to Daily Log</button>
                    </div>
                `;
            } else if (tab === 'sayFood') {
                area.innerHTML = `
                    <div style="background:var(--card-inner); border:1px solid var(--border); padding:1rem; border-radius:16px;">
                        <div style="font-weight:800; font-size:0.95rem; margin-bottom:0.3rem;">🎙️ Say or Type Your Meal</div>
                        <p style="font-size:0.78rem; color:var(--text-muted); margin-bottom:0.8rem;">Describe what you ate (or tap your keyboard mic) and AI will calculate exact calories & macros.</p>
                        <input type="text" id="sayFoodText" class="ob-input" placeholder="e.g. 2 paneer paratha with 1 cup curd" style="margin-bottom:0.7rem;">
                        <button class="btn-3d" id="sayFoodBtn" onclick="analyzeSayFood()">Calculate & Preview Portion</button>
                    </div>
                `;
            } else if (tab === 'barcode') {
                area.innerHTML = `
                    <div style="background:var(--card-inner); border:1px solid var(--border); padding:1rem; border-radius:16px; text-align:center;">
                        <div style="font-weight:800; font-size:0.95rem; margin-bottom:0.3rem;">║▌║ Scan Product / Nutrition Label</div>
                        <p style="font-size:0.78rem; color:var(--text-muted); margin-bottom:0.8rem;">Snap a photo of any packaged food or nutrition label to extract exact macros.</p>
                        <button class="btn-3d" onclick="closeFoodSheet(); document.getElementById('cameraInput').click();">Open Camera Scanner</button>
                    </div>
                `;
            }
        }

        function renderPresetRows(list, queryStr = '') {
            const area = document.getElementById('sheetDynamicContent');
            let html = '';

            if (queryStr.trim().length > 0) {
                html += `
                    <div class="food-preset-row" style="border-color:rgba(239,68,68,0.45); background:rgba(239,68,68,0.08);">
                        <div>
                            <div style="font-weight:800; font-size:0.88rem; color:#fff;">✦ Search AI for "${queryStr}"</div>
                            <div style="font-size:0.74rem; color:var(--text-muted);">Get instant calories & macros for any food</div>
                        </div>
                        <button class="plus-circle" style="background:var(--accent-red); color:#fff;" onclick="searchFoodWithAI('${queryStr.replace(/'/g, "\\'")}')">&rarr;</button>
                    </div>
                `;
            }

            html += list.map((item) => `
                <div class="food-preset-row">
                    <div style="flex:1; cursor:pointer;" onclick='openPortionAdjuster(${JSON.stringify(item)})'>
                        <div style="font-weight:700; font-size:0.88rem;">${item.name}</div>
                        <div style="font-size:0.74rem; color:var(--text-muted); margin-top:0.15rem;">
                            <span style="color:var(--green);">✔</span> ${item.calories} kcal • P: ${item.protein}g • C: ${item.carbs}g • F: ${item.fats}g
                        </div>
                    </div>
                    <button class="plus-circle" onclick='openPortionAdjuster(${JSON.stringify(item)})'>+</button>
                </div>
            `).join('');

            area.innerHTML = html;
        }

        function filterFoodList() {
            let q = document.getElementById('foodSearchInput').value;
            document.getElementById('clearSearchBtn').style.display = q.length > 0 ? 'block' : 'none';
            let combined = [...customFoods, ...PRESET_FOODS];
            let filtered = combined.filter(f => f.name.toLowerCase().includes(q.toLowerCase()));
            renderPresetRows(filtered, q);
        }

        async function searchFoodWithAI(queryStr) {
            closeFoodSheet();
            document.getElementById('aiModal').style.display = 'flex';
            document.getElementById('modalTitle').innerText = 'Searching "' + queryStr + '"...';
            document.getElementById('modalLoader').style.display = 'block';
            document.getElementById('modalBody').innerHTML = '';

            try {
                const res = await fetch('/parse_text_food', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ text: queryStr })
                });
                const data = await res.json();
                document.getElementById('modalLoader').style.display = 'none';
                if (data.error) {
                    document.getElementById('modalBody').innerHTML = '<p style="color:#ef4444;">' + data.error + '</p>';
                    return;
                }
                openPortionAdjuster(data);
            } catch (e) {
                document.getElementById('modalLoader').style.display = 'none';
                document.getElementById('modalBody').innerHTML = '<p style="color:#ef4444;">Network error.</p>';
            }
        }

        /* PORTION & QUANTITY ADJUSTER MODAL */
        let pendingFoodItem = null;
        let pendingQty = 1;

        function openPortionAdjuster(item) {
            closeFoodSheet();
            pendingFoodItem = item;
            pendingQty = 1;

            document.getElementById('aiModal').style.display = 'flex';
            document.getElementById('modalLoader').style.display = 'none';
            document.getElementById('modalTitle').innerText = item.name;
            renderPortionModalBody();
        }

        function setPendingQty(val) {
            pendingQty = Math.max(0.5, Math.round(val * 10) / 10);
            renderPortionModalBody();
        }

        function renderPortionModalBody() {
            let d = pendingFoodItem;
            let q = pendingQty;
            let cal = Math.round(d.calories * q);
            let prot = Math.round(d.protein * q * 10) / 10;
            let carb = Math.round(d.carbs * q * 10) / 10;
            let fat = Math.round(d.fats * q * 10) / 10;

            document.getElementById('modalBody').innerHTML = `
                ${d.notes ? `<p style="font-size:0.82rem; color:var(--text-muted); margin-bottom:0.9rem;">${d.notes}</p>` : ''}
                
                <div style="display:flex; justify-content:space-between; align-items:center; background:var(--card-inner); border:1px solid var(--border); padding:0.75rem 1rem; border-radius:14px; margin-bottom:0.8rem;">
                    <span style="font-size:0.85rem; font-weight:700;">Quantity / Servings</span>
                    <div style="display:flex; align-items:center; gap:0.7rem;">
                        <button class="qty-step-btn" style="width:30px; height:30px;" onclick="setPendingQty(pendingQty - 0.5)">-</button>
                        <strong style="font-size:1.05rem; min-width:36px; text-align:center;">${q}x</strong>
                        <button class="qty-step-btn" style="width:30px; height:30px;" onclick="setPendingQty(pendingQty + 0.5)">+</button>
                    </div>
                </div>

                <div style="display:flex; gap:0.4rem; justify-content:center; margin-bottom:1rem;">
                    ${[0.5, 1, 1.5, 2, 3].map(m => `<button class="mult-chip ${q === m ? 'active' : ''}" onclick="setPendingQty(${m})">${m}x</button>`).join('')}
                </div>

                <div style="display:grid; grid-template-columns:repeat(4,1fr); gap:0.5rem; text-align:center; background:var(--card-inner); padding:0.8rem; border-radius:12px; margin-bottom:1rem;">
                    <div><div style="font-size:0.7rem; color:var(--text-muted);">Calories</div><strong>${cal}</strong></div>
                    <div><div style="font-size:0.7rem; color:var(--text-muted);">Protein</div><strong style="color:#ef4444;">${prot}g</strong></div>
                    <div><div style="font-size:0.7rem; color:var(--text-muted);">Carbs</div><strong>${carb}g</strong></div>
                    <div><div style="font-size:0.7rem; color:var(--text-muted);">Fats</div><strong>${fat}g</strong></div>
                </div>

                <button class="btn-3d" onclick="confirmPendingMeal()">+ Add ${q}x to Meals</button>
            `;
        }

        function confirmPendingMeal() {
            if (!pendingFoodItem) return;
            addMealToDay(pendingFoodItem, pendingQty);
            closeModal();
        }

        function submitQuickLog() {
            let name = document.getElementById('qlName').value.trim();
            let cal = Number(document.getElementById('qlCal').value || 0);
            let prot = Number(document.getElementById('qlProt').value || 0);
            let carb = Number(document.getElementById('qlCarb').value || 0);
            let fat = Number(document.getElementById('qlFat').value || 0);
            let qty = Number(document.getElementById('qlQty').value || 1);

            if (!name || cal <= 0) {
                showToast('Enter food name and calories');
                return;
            }
            let item = { name, calories: cal, protein: prot, carbs: carb, fats: fat };
            customFoods.unshift(item);
            addMealToDay(item, qty);
            closeFoodSheet();
        }

        async function analyzeSayFood() {
            let text = document.getElementById('sayFoodText').value.trim();
            if (!text) return;
            let btn = document.getElementById('sayFoodBtn');
            btn.innerText = 'Calculating...';

            try {
                const res = await fetch('/parse_text_food', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ text: text })
                });
                const data = await res.json();
                btn.innerText = 'Calculate & Preview Portion';
                if (data.error) {
                    showToast(data.error);
                    return;
                }
                openPortionAdjuster(data);
            } catch (e) {
                showToast('Network error');
                btn.innerText = 'Calculate & Preview Portion';
            }
        }

        function openWorkoutModal() {
            document.getElementById('aiModal').style.display = 'flex';
            document.getElementById('modalTitle').innerText = '🔥 Log Burned Calories';
            document.getElementById('modalLoader').style.display = 'none';
            document.getElementById('modalBody').innerHTML = `
                <label class="ob-label">Workout / Activity Name</label>
                <input type="text" id="wkName" class="ob-input" placeholder="e.g. 60 min Powerlifting / Walk">
                <label class="ob-label">Calories Burned (kcal)</label>
                <input type="number" id="wkCal" class="ob-input" placeholder="e.g. 300">
                <button class="btn-3d" onclick="saveWorkout()">+ Add Burned Calories</button>
            `;
        }

        function saveWorkout() {
            let extra = Number(document.getElementById('wkCal').value || 0);
            if (extra > 0) {
                allHistory[activeDateKey].burned += extra;
                saveState();
                renderAll();
                closeModal();
                showToast('+' + extra + ' kcal burned added!');
            }
        }

        function renderHistoryPage() {
            let container = document.getElementById('historyContainer');
            let dates = Object.keys(allHistory).sort().reverse();
            let html = '';

            dates.forEach(date => {
                let day = allHistory[date];
                let totCal = day.meals.reduce((s, m) => s + m.calories, 0);
                let totProt = Math.round(day.meals.reduce((s, m) => s + m.protein, 0) * 10) / 10;
                let totCarb = Math.round(day.meals.reduce((s, m) => s + m.carbs, 0) * 10) / 10;
                let totFat = Math.round(day.meals.reduce((s, m) => s + m.fats, 0) * 10) / 10;

                html += `
                    <div class="card">
                        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.6rem; border-bottom:1px solid var(--border); padding-bottom:0.5rem;">
                            <strong>${date === TODAY_KEY ? 'Today (' + date + ')' : date}</strong>
                            <strong style="color:var(--accent-red);">${totCal} kcal</strong>
                        </div>
                        <div style="display:flex; justify-content:space-between; font-size:0.8rem; color:var(--text-muted); margin-bottom:0.6rem;">
                            <span>Protein: <strong style="color:#fff;">${totProt}g</strong></span>
                            <span>Carbs: <strong style="color:#fff;">${totCarb}g</strong></span>
                            <span>Fats: <strong style="color:#fff;">${totFat}g</strong></span>
                        </div>
                        ${day.meals.length === 0 ? '<div style="font-size:0.78rem; color:var(--text-muted);">No meals logged</div>' : 
                          day.meals.map(m => `<div style="font-size:0.82rem; padding:0.25rem 0;">• ${m.qty || 1}x ${m.name} (${m.calories} kcal, ${m.protein}g P)</div>`).join('')}
                    </div>
                `;
            });
            container.innerHTML = html;
        }

        function clearAllHistory() {
            allHistory = {};
            ensureDay(TODAY_KEY);
            activeDateKey = TODAY_KEY;
            saveState();
            renderWeekStrip();
            renderAll();
            renderHistoryPage();
            showToast('All history reset to 0');
        }

        function closeModal() { document.getElementById('aiModal').style.display = 'none'; }

        /* AI FOOD PHOTO SCANNER WITH 800PX CANVAS COMPRESSION */
        function scanMealPhoto(event) {
            const file = event.target.files[0];
            if (!file) return;

            document.getElementById('aiModal').style.display = 'flex';
            document.getElementById('modalTitle').innerText = 'Scanning Meal...';
            document.getElementById('modalLoader').style.display = 'block';
            document.getElementById('modalBody').innerHTML = '';

            const img = new Image();
            img.onload = function() {
                const canvas = document.createElement('canvas');
                const maxW = 800;
                const scale = Math.min(1, maxW / img.width);
                canvas.width = img.width * scale;
                canvas.height = img.height * scale;
                canvas.getContext('2d').drawImage(img, 0, 0, canvas.width, canvas.height);
                const compressedDataUrl = canvas.toDataURL('image/jpeg', 0.8);

                fetch('/scan_food', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ image: compressedDataUrl })
                })
                .then(async res => {
                    const text = await res.text();
                    document.getElementById('modalLoader').style.display = 'none';
                    try {
                        const data = JSON.parse(text);
                        if (data.error) {
                            document.getElementById('modalBody').innerHTML = '<p style="color:#ef4444; font-size:0.85rem;">' + data.error + '</p>';
                            return;
                        }
                        openPortionAdjuster(data);
                    } catch (parseErr) {
                        document.getElementById('modalBody').innerHTML = '<p style="color:#ef4444; font-size:0.85rem;">Server error (' + res.status + '): ' + text.slice(0, 120) + '</p>';
                    }
                })
                .catch(err => {
                    document.getElementById('modalLoader').style.display = 'none';
                    document.getElementById('modalBody').innerHTML = '<p style="color:#ef4444; font-size:0.85rem;">Network error: ' + err.message + '</p>';
                });
            };
            img.src = URL.createObjectURL(file);
            event.target.value = '';
        }

        /* AI COACH */
        function openCoachModal() {
            document.getElementById('aiModal').style.display = 'flex';
            document.getElementById('modalTitle').innerText = '✦ PSH Diet AI Coach';
            document.getElementById('modalLoader').style.display = 'none';
            document.getElementById('modalBody').innerHTML = `
                <div id="coachReply" style="background:var(--card-inner); border:1px solid var(--border); padding:0.9rem; border-radius:12px; font-size:0.85rem; line-height:1.45; margin-bottom:0.8rem;">
                    Hi! Your BMI is ${userProfile ? userProfile.bmi : '0'} and your daily target is ${userProfile ? userProfile.goalCal : '0'} kcal. Ask me anything about your meals, macros, or workouts!
                </div>
                <div style="display:flex; gap:0.5rem;">
                    <input type="text" id="coachPrompt" placeholder="Ask AI Coach..." style="flex:1; background:var(--bg-dark); border:1px solid var(--border); color:#fff; padding:0.75rem; border-radius:12px; outline:none;">
                    <button onclick="askCoach()" style="background:var(--accent-red); color:#fff; border:none; padding:0 1.1rem; border-radius:12px; font-weight:700; cursor:pointer;">Ask</button>
                </div>
            `;
        }

        async function askCoach() {
            let q = document.getElementById('coachPrompt').value.trim();
            if (!q) return;
            document.getElementById('coachReply').innerText = 'Thinking...';
            try {
                const res = await fetch('/coach_chat', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        message: q,
                        profile: userProfile,
                        todayMeals: allHistory[activeDateKey].meals
                    })
                });
                const data = await res.json();
                document.getElementById('coachReply').innerText = data.reply;
            } catch (e) {
                document.getElementById('coachReply').innerText = 'Network error. Please try again.';
            }
        }

        if ('serviceWorker' in navigator) {
            navigator.serviceWorker.register('/sw.js');
        }

        checkOnboarding();
    </script>
</body>
</html>'''

@app.route('/')
def index():
    return html_content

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
    js = "self.addEventListener('fetch', function(event) {});"
    return js, 200, {'Content-Type': 'application/javascript'}

@app.route('/scan_food', methods=['POST'])
def scan_food():
    try:
        data = request.json
        image_data = data['image'].split(',')[1]
        img_bytes = base64.b64decode(image_data)
        img = Image.open(BytesIO(img_bytes))

        prompt = 'Analyze this food or nutrition label image carefully. Estimate single-serving portion nutrition. Respond ONLY with valid JSON (no markdown backticks): {"name": "Meal Title", "calories": 450, "protein": 25, "carbs": 45, "fats": 15, "notes": "1-line breakdown of items"}'
        response = client.models.generate_content(
            model='gemini-3.5-flash-lite',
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
        prompt = f'Estimate nutrition for 1 standard serving of: "{text}". Respond ONLY with valid JSON (no markdown backticks): {{"name": "Meal Title", "calories": 400, "protein": 20, "carbs": 45, "fats": 12, "notes": "1 standard serving"}}'
        response = client.models.generate_content(
            model='gemini-3.5-flash-lite',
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
        prompt = f"User stats: {data.get('profile')}. Logged meals today: {data.get('todayMeals')}. User asks: {data.get('message')}. Give a short, practical fitness & nutrition answer."
        response = client.models.generate_content(
            model='gemini-3.5-flash-lite',
            contents=prompt
        )
        return jsonify({"reply": response.text})
    except Exception as e:
        return jsonify({"reply": f"Error: {str(e)}"})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
