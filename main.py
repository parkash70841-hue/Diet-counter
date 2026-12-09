import os, re, json, base64, logging
from io import BytesIO
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError
from flask import Flask, request, jsonify, render_template_string
from PIL import Image, UnidentifiedImageError

try:
    from google import genai
except Exception:
    genai = None

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
log = logging.getLogger("psh")
MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")

def client():
    key = os.getenv("GEMINI_API_KEY", "").strip()
    if not key:
        return None
    if genai is None:
        raise RuntimeError("google-genai is not installed")
    return genai.Client(api_key=key)

def parse_json(text):
    text = re.sub(r"^\s*```(?:json)?\s*|\s*```\s*$", "", (text or "").strip(), flags=re.I)
    try:
        return json.loads(text)
    except Exception:
        a, b = text.find("{"), text.rfind("}")
        if a >= 0 and b > a:
            return json.loads(text[a:b+1])
        a, b = text.find("["), text.rfind("]")
        if a >= 0 and b > a:
            return json.loads(text[a:b+1])
        raise ValueError("AI returned invalid JSON")

def normalize(data):
    items = data.get("items", [data]) if isinstance(data, dict) else data if isinstance(data, list) else []
    out = []
    for x in items[:20]:
        if not isinstance(x, dict): continue
        def num(*keys):
            for k in keys:
                try: return max(0, round(float(x.get(k, 0) or 0), 1))
                except (ValueError, TypeError): pass
            return 0
        out.append({"name": str(x.get("name") or x.get("food") or "Food")[:100],
                    "qty": min(num("qty", "quantity") or 1, 50),
                    "calories": num("calories", "kcal"), "protein": num("protein", "protein_g"),
                    "carbs": num("carbs", "carbohydrates"), "fats": num("fats", "fat"),
                    "serving": str(x.get("serving") or "estimated serving")[:80]})
    return out

FOODS = [
("dal","Dal",180,11,27,4),("chawal","Cooked rice",205,4,45,.4),("rice","Cooked rice",205,4,45,.4),
("roti","Whole-wheat roti",110,3.5,22,1.5),("chapati","Whole-wheat roti",110,3.5,22,1.5),
("paneer","Paneer",265,18,4,20),("curd","Plain curd",100,6,8,4),("dahi","Plain curd",100,6,8,4),
("milk","Milk",150,8,12,8),("banana","Banana",105,1.3,27,.4),("apple","Apple",95,.5,25,.3),
("egg","Boiled egg",78,6,.6,5),("chicken","Cooked chicken",220,31,0,10),("oats","Oats",150,5,27,3),
("poha","Poha",250,5,45,6),("idli","Idli",60,2,12,.4),("dosa","Plain dosa",170,4,28,4),
("paratha","Plain paratha",260,6,35,11),("rajma","Rajma",220,13,39,1),("chole","Chole",240,12,35,7),
("peanut","Peanuts",170,7,6,14),("almond","Almonds",165,6,6,14),("bread","Bread",80,3,15,1),
("potato","Potato",130,3,30,.2),("salad","Mixed salad",50,2,10,.5)]

def local_estimate(text):
    q = text.lower()
    found = []
    for token, name, kcal, protein, carbs, fats in FOODS:
        if token in q:
            m = re.search(r"(\d+(?:\.\d+)?)\s*(?:x\s*)?" + re.escape(token), q)
            qty = min(float(m.group(1)), 20) if m else 1
            found.append({"name":name,"qty":qty,"calories":kcal,"protein":protein,
                          "carbs":carbs,"fats":fats,"serving":"approx. common serving"})
    return found

def estimate(text):
    c = client()
    if c is None:
        items = local_estimate(text)
        return {"items":items,"source":"local_estimate",
                "notice":"Approximate built-in estimates. Verify the food and serving size."} if items else {
                "items":[],"source":"unavailable","notice":"AI is not configured. Add GEMINI_API_KEY in Render, or enter the food manually."}
    prompt = ('Estimate nutrition for this meal. Return ONLY JSON in this shape: '
              '{"items":[{"name":"food","qty":1,"serving":"one bowl","calories":200,"protein":8,"carbs":30,"fats":5}]}. '
              'Use common Indian servings where appropriate. Values are approximate, not exact. Meal: ' + text[:700])
    return {"items":normalize(parse_json(c.models.generate_content(model=MODEL,contents=prompt).text)),
            "source":"gemini","notice":"AI values are estimates. Confirm the portion."}

@app.get("/")
def home(): return render_template_string(HTML)

@app.get("/health")
def health(): return jsonify(ok=True, service="PSH Nutrition", ai_configured=bool(os.getenv("GEMINI_API_KEY")))

@app.get("/manifest.json")
def manifest():
    return jsonify(name="PSH Nutrition Tracker",short_name="PSH",start_url="/",display="standalone",
                   background_color="#09090b",theme_color="#ef4444")

@app.get("/sw.js")
def sw():
    return "self.addEventListener('install',e=>self.skipWaiting());self.addEventListener('activate',e=>e.waitUntil(clients.claim()));", 200, {"Content-Type":"application/javascript","Cache-Control":"no-cache"}

@app.post("/api/food/estimate")
def food_estimate():
    data=request.get_json(silent=True) or {}; text=str(data.get("text","")).strip()
    if not text: return jsonify(error="Enter a food description."),400
    try: return jsonify(estimate(text))
    except Exception as e:
        log.exception("food estimate error")
        return jsonify(error="Food estimate failed. Check the Gemini key/model.",detail=str(e)[:250]),502

@app.post("/api/food/scan")
def food_scan():
    data=request.get_json(silent=True) or {}; raw=str(data.get("image",""))
    if not raw: return jsonify(error="No image received."),400
    try:
        blob=base64.b64decode(raw.split(",",1)[-1],validate=True)
        if len(blob)>7*1024*1024: return jsonify(error="Image must be under 7 MB."),413
        img=Image.open(BytesIO(blob)).convert("RGB"); img.thumbnail((1400,1400))
        c=client()
        if c is None: return jsonify(error="Image AI requires GEMINI_API_KEY in Render Environment Variables."),503
        prompt=('Identify foods in the photo and estimate per visible serving. Return ONLY JSON: '
                '{"items":[{"name":"food","qty":1,"serving":"one bowl","calories":200,"protein":8,"carbs":30,"fats":5}]}. '
                'If unclear, say so in the food name. Values are estimates.')
        items=normalize(parse_json(c.models.generate_content(model=MODEL,contents=[img,prompt]).text))
        return jsonify(items=items,source="gemini",notice="Photo estimates may be inaccurate; confirm food and portion.")
    except (ValueError,UnidentifiedImageError):
        return jsonify(error="Could not read image. Use a clear JPG or PNG."),400
    except Exception as e:
        log.exception("image scan error")
        return jsonify(error="Image analysis failed. Check Gemini configuration.",detail=str(e)[:250]),502

@app.get("/api/barcode/<code>")
def barcode(code):
    if not re.fullmatch(r"\d{8,14}",code): return jsonify(error="Barcode must be 8–14 digits."),400
    try:
        req=Request("https://world.openfoodfacts.org/api/v2/product/"+code+".json",
                    headers={"User-Agent":"PSH-Nutrition/1.0"})
        with urlopen(req,timeout=8) as r: payload=json.loads(r.read().decode())
        if payload.get("status")!=1: return jsonify(error="Product not found. Enter it manually."),404
        p=payload.get("product") or {}; n=p.get("nutriments") or {}
        kcal=n.get("energy-kcal_100g")
        if kcal is None and n.get("energy_100g") is not None: kcal=float(n["energy_100g"])/4.184
        return jsonify(items=[{"name":p.get("product_name") or "Packaged food","qty":1,
            "serving":"per 100 g (adjust serving)","calories":round(float(kcal or 0),1),
            "protein":round(float(n.get("proteins_100g") or 0),1),
            "carbs":round(float(n.get("carbohydrates_100g") or 0),1),
            "fats":round(float(n.get("fat_100g") or 0),1)}],
            notice="Values are per 100 g when package serving data is unavailable. Check the label.")
    except (HTTPError,URLError,TimeoutError,ValueError) as e:
        log.warning("barcode lookup failed: %s",e)
        return jsonify(error="Barcode lookup unavailable. Try manual entry."),502

@app.post("/api/coach")
def coach():
    data=request.get_json(silent=True) or {}; msg=str(data.get("message","")).strip()
    if not msg: return jsonify(error="Write a question first."),400
    c=client()
    if c is None: return jsonify(reply="AI Coach needs GEMINI_API_KEY in Render Environment Variables. Manual meal logging and history still work.")
    prompt=("You are a supportive general wellness and food education coach; user may be a teenager. "
            "Never recommend fasting, skipping meals, calorie deficits, weight-loss targets, restrictive eating, "
            "supplements, or body-shape goals. Encourage regular meals, variety, hydration and trusted adult/qualified "
            "clinician support for personal medical questions. Keep concise and non-judgmental. "
            "Logged foods: "+json.dumps(data.get("meals",[])[:20])[:2000]+". Question: "+msg[:700])
    try:
        reply=c.models.generate_content(model=MODEL,contents=prompt).text or "No reply generated."
        return jsonify(reply=reply[:2500])
    except Exception as e:
        log.exception("coach error")
        return jsonify(error="AI Coach failed. Check Gemini configuration.",detail=str(e)[:250]),502

@app.errorhandler(413)
def too_large(_): return jsonify(error="Upload too large. Choose a smaller image."),413

HTML = r"""
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#09090b"><link rel="manifest" href="/manifest.json"><title>PSH Nutrition</title>
<style>
:root{--bg:#09090b;--p:#141417;--p2:#202027;--line:#303038;--red:#ef4444;--txt:#fafafa;--muted:#a1a1aa}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--txt);font:15px/1.45 system-ui;padding-bottom:90px}button,input,textarea{font:inherit}button{cursor:pointer}
header{position:sticky;top:0;background:#09090bee;backdrop-filter:blur(12px);border-bottom:1px solid var(--line);z-index:3}.top{max-width:760px;margin:auto;padding:14px 16px;display:flex;justify-content:space-between;align-items:center}.brand{font-weight:900}.brand span{color:var(--red)}main{max-width:760px;margin:auto;padding:16px}.page{display:none}.page.active{display:block}
h1{font-size:24px;margin:10px 0 2px}.sub,.muted,small{color:var(--muted);font-size:12px}.card{background:var(--p);border:1px solid var(--line);border-radius:17px;padding:15px;margin:12px 0}.grid{display:grid;grid-template-columns:repeat(2,1fr);gap:9px}.metric{background:var(--p2);border-radius:13px;padding:13px}.metric strong{display:block;font-size:22px}.row{display:flex;justify-content:space-between;align-items:center;gap:10px}
.btn{border:0;background:var(--red);color:white;font-weight:800;border-radius:11px;padding:11px 13px}.btn.alt{background:var(--p2);border:1px solid var(--line);color:white}.btn:disabled{opacity:.55}
input,textarea{width:100%;background:#0c0c0f;border:1px solid var(--line);border-radius:11px;color:white;padding:12px;margin:6px 0}textarea{min-height:80px}.actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}.actions .btn{flex:1}.tabs{position:fixed;bottom:0;left:0;right:0;background:#121216f5;border-top:1px solid var(--line);display:flex;justify-content:center;padding:8px 4px max(8px,env(safe-area-inset-bottom));z-index:5}.tab{flex:1;max-width:150px;background:none;border:0;color:var(--muted);font-size:11px;padding:6px}.tab b{display:block;font-size:19px}.tab.active{color:white}
.dayrow{display:flex;gap:6px;overflow:auto;margin:12px 0}.day{min-width:48px;background:var(--p);border:1px solid var(--line);color:var(--muted);border-radius:12px;padding:7px}.day.active{border-color:var(--red);color:white}.meal{display:flex;justify-content:space-between;gap:10px;padding:11px 0;border-bottom:1px solid var(--line)}.meal:last-child{border:0}.food{background:var(--p2);padding:11px;border-radius:12px;margin:8px 0}.notice{color:#fbbf24;font-size:12px;margin:8px 0}.empty{text-align:center;color:var(--muted);padding:16px}.pill{font-size:10px;color:#fecaca;background:#451a1a;padding:4px 8px;border-radius:20px}.water{font-size:25px;letter-spacing:3px}.chat{max-height:320px;overflow:auto}.bubble{white-space:pre-wrap;background:var(--p2);padding:10px 12px;border-radius:12px;margin:7px 0}.bubble.me{background:#451a1a;margin-left:22px}.toast{position:fixed;top:12px;left:50%;transform:translate(-50%,-150%);background:#292930;border:1px solid #555;padding:10px 14px;border-radius:12px;z-index:10;transition:.2s}.toast.show{transform:translate(-50%,0)}
@media(min-width:650px){main{padding:24px}.grid{grid-template-columns:repeat(4,1fr)}}
</style></head><body><div class="toast" id="toast"></div>
<header><div class="top"><div><div class="brand">PSH <span>NUTRITION</span></div><div class="muted">Meal journal · Food estimates · Wellness</div></div><button class="btn alt" id="coachOpen">✦ AI Coach</button></div></header>
<main>
<section class="page active" id="home"><div class="row"><div><h1>Your day</h1><div class="sub" id="dateLabel"></div></div><span class="pill">ESTIMATES ONLY</span></div><div class="dayrow" id="days"></div>
<div class="grid"><div class="metric"><span class="muted">Food energy logged</span><strong id="kcal">0</strong><small>kcal · approximate</small></div><div class="metric"><span class="muted">Protein</span><strong id="protein">0 g</strong><small>from logged meals</small></div><div class="metric"><span class="muted">Carbs</span><strong id="carbs">0 g</strong><small>approximate</small></div><div class="metric"><span class="muted">Fat</span><strong id="fats">0 g</strong><small>approximate</small></div></div>
<div class="card"><div class="row"><b>Meals & snacks</b><button class="btn" id="addTop">＋ Add food</button></div><div id="meals"></div></div>
<div class="card"><div class="row"><b>Water check-in</b><span class="muted" id="waterCount">0 glasses</span></div><div class="water" id="waterDots">○ ○ ○ ○ ○ ○ ○ ○</div><div class="actions"><button class="btn alt" id="waterMinus">−</button><button class="btn" id="waterPlus">＋ Add glass</button></div><small>Hydration needs vary; use this as a reminder only.</small></div>
<div class="card"><b>How are you feeling?</b><div class="actions" id="moods"><button class="btn alt" data-mood="Good">Good</button><button class="btn alt" data-mood="Okay">Okay</button><button class="btn alt" data-mood="Tired">Tired</button><button class="btn alt" data-mood="Stressed">Stressed</button></div><small id="moodText"></small></div>
<p class="muted">Nutrition values are estimates, not targets or instructions to eat less. For personal nutrition or medical concerns, talk with a trusted adult and qualified health professional.</p></section>
<section class="page" id="log"><h1>Add food</h1><div class="sub">Search, describe, scan, or enter a meal manually.</div>
<div class="card"><b>AI food search</b><input id="foodText" placeholder="e.g. 2 rotis, dal and curd"><button class="btn" id="estimateBtn">✦ Estimate nutrition</button><div id="estimateResult"></div></div>
<div class="card"><b>Food photo scanner</b><p class="muted">Take a clear meal photo. Results are estimates.</p><input id="photo" type="file" accept="image/*" capture="environment"><button class="btn alt" id="scanBtn">Analyze photo</button><div id="scanResult"></div></div>
<div class="card"><b>Barcode lookup</b><p class="muted">Enter barcode digits or use a supported camera scanner.</p><input id="barcode" inputmode="numeric" placeholder="8–14 digit barcode"><div class="actions"><button class="btn alt" id="lookupBtn">Look up</button><button class="btn alt" id="cameraBtn">Use camera</button></div><video id="video" playsinline style="display:none;width:100%;margin-top:10px"></video><div id="barcodeResult"></div></div>
<div class="card"><b>Manual food entry</b><input id="mName" placeholder="Food name"><div class="grid"><input id="mCal" type="number" min="0" placeholder="Calories"><input id="mPro" type="number" min="0" placeholder="Protein g"><input id="mCarb" type="number" min="0" placeholder="Carbs g"><input id="mFat" type="number" min="0" placeholder="Fat g"></div><button class="btn" id="manualBtn">Add to meal log</button></div></section>
<section class="page" id="recipes"><h1>Simple meal ideas</h1><div class="sub">Flexible ideas; adapt ingredients and portions to your needs.</div><div id="recipeList"></div></section>
<section class="page" id="history"><h1>Meal history</h1><div class="sub">Saved in this browser on this device.</div><div id="historyList"></div><button class="btn alt" id="exportBtn">Export data (JSON)</button></section>
<section class="page" id="routine"><h1>Meal rhythm</h1><div class="sub">A steady routine page, not a fasting timer.</div><div class="card"><p class="muted">Regular meals and snacks can support energy for school, training and everyday life.</p><input id="nextMeal" placeholder="Next meal / snack idea"><textarea id="routineNote" placeholder="A reminder that could help you take a meal break"></textarea><button class="btn" id="saveRoutine">Save note</button><small id="routineSaved"></small></div></section>
<section class="page" id="coach"><h1>AI Coach</h1><div class="sub">General food and wellness education, not medical advice.</div><div class="card"><div class="chat" id="chat"></div><textarea id="coachMsg" placeholder="Ask about balanced meals, food variety, hydration or meal prep..."></textarea><button class="btn" id="sendCoach">Send question</button></div></section>
</main><nav class="tabs"><button class="tab active" data-page="home"><b>⌂</b>Today</button><button class="tab" data-page="log"><b>＋</b>Add food</button><button class="tab" data-page="recipes"><b>♨</b>Ideas</button><button class="tab" data-page="history"><b>▤</b>History</button><button class="tab" data-page="routine"><b>◷</b>Routine</button></nav>
<script>
(()=>{
const $=id=>document.getElementById(id),KEY="psh_nutrition_v2",today=()=>new Date().toLocaleDateString("en-CA");
let db;try{db=JSON.parse(localStorage.getItem(KEY))||{days:{},routine:{}}}catch(e){db={days:{},routine:{}}}
let date=today(),stream=null,scanTimer=null;
const save=()=>localStorage.setItem(KEY,JSON.stringify(db));
const day=()=>db.days[date]||(db.days[date]={meals:[],water:0,mood:""});
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const n=x=>Math.round(Number(x)||0);
function toast(s){$("toast").textContent=s;$("toast").classList.add("show");setTimeout(()=>$("toast").classList.remove("show"),2300)}
function page(id){document.querySelectorAll(".page").forEach(x=>x.classList.toggle("active",x.id===id));document.querySelectorAll(".tab").forEach(x=>x.classList.toggle("active",x.dataset.page===id));if(id==="history")history();if(id==="recipes")recipes();window.scrollTo(0,0)}
document.querySelectorAll(".tab").forEach(b=>b.onclick=()=>page(b.dataset.page));$("coachOpen").onclick=()=>page("coach");$("addTop").onclick=()=>page("log");
function render(){
 const base=new Date(date+"T12:00:00"),start=new Date(base);start.setDate(base.getDate()-3);
 $("days").innerHTML=Array.from({length:7},(_,i)=>{let d=new Date(start);d.setDate(start.getDate()+i);let k=d.toLocaleDateString("en-CA");return `<button class="day ${k===date?"active":""}" data-date="${k}">${d.toLocaleDateString(undefined,{weekday:"short"})}<br><b>${d.getDate()}</b></button>`}).join("");
 $("days").querySelectorAll("button").forEach(b=>b.onclick=()=>{date=b.dataset.date;render()});
 let d=day(),t=d.meals.reduce((a,m)=>{["calories","protein","carbs","fats"].forEach(k=>a[k]+=Number(m[k])||0);return a},{calories:0,protein:0,carbs:0,fats:0});
 $("dateLabel").textContent=new Date(date+"T12:00:00").toLocaleDateString(undefined,{weekday:"long",month:"long",day:"numeric"});
 $("kcal").textContent=n(t.calories);$("protein").textContent=n(t.protein)+" g";$("carbs").textContent=n(t.carbs)+" g";$("fats").textContent=n(t.fats)+" g";
 $("meals").innerHTML=d.meals.length?d.meals.map((m,i)=>`<div class="meal"><div><b>${esc(m.name)}</b><div class="muted">${n(m.calories)} kcal est. · P ${n(m.protein)}g · C ${n(m.carbs)}g · F ${n(m.fats)}g</div></div><button class="btn alt" data-del="${i}">Remove</button></div>`).join(""):'<div class="empty">No meals logged yet.</div>';
 $("meals").querySelectorAll("[data-del]").forEach(b=>b.onclick=()=>{d.meals.splice(+b.dataset.del,1);save();render()});
 $("waterCount").textContent=d.water+" glasses";$("waterDots").textContent=Array.from({length:8},(_,i)=>i<Math.min(d.water,8)?"●":"○").join(" ");
 $("moodText").textContent=d.mood?"Saved check-in: "+d.mood:"";
}
function add(m){day().meals.push({name:m.name||"Food",calories:+m.calories||0,protein:+m.protein||0,carbs:+m.carbs||0,fats:+m.fats||0});save();render();toast("Added to meal log")}
$("waterPlus").onclick=()=>{day().water=Math.min(30,day().water+1);save();render()};$("waterMinus").onclick=()=>{day().water=Math.max(0,day().water-1);save();render()};
$("moods").onclick=e=>{let b=e.target.closest("[data-mood]");if(b){day().mood=b.dataset.mood;save();render()}};
async function api(url,opt={}){let r=await fetch(url,{...opt,headers:{"Content-Type":"application/json",...(opt.headers||{})}});let d=await r.json().catch(()=>({error:"Invalid server response"}));if(!r.ok)throw Error(d.error||d.detail||"Request failed ("+r.status+")");return d}
function showItems(items,target,notice){let el=$(target);el.innerHTML=notice?`<p class="notice">${esc(notice)}</p>`:"";if(!items?.length){el.innerHTML+='<div class="empty">No estimate available. Try manual entry.</div>';return}el.innerHTML+=items.map((x,i)=>`<div class="food"><div class="row"><b>${esc(x.name)}</b><span class="pill">${n(x.calories)} kcal</span></div><small>${esc(x.serving||"estimated serving")} · P ${n(x.protein)}g · C ${n(x.carbs)}g · F ${n(x.fats)}g</small><p><button class="btn" data-add="${i}">Add food</button></p></div>`).join("");el.querySelectorAll("[data-add]").forEach(b=>b.onclick=()=>add(items[+b.dataset.add]))}
$("estimateBtn").onclick=async()=>{let text=$("foodText").value.trim();if(!text)return toast("Enter food description");$("estimateBtn").disabled=true;try{let d=await api("/api/food/estimate",{method:"POST",body:JSON.stringify({text})});showItems(d.items,"estimateResult",d.notice)}catch(e){$("estimateResult").innerHTML=`<p class="notice">${esc(e.message)}</p>`}finally{$("estimateBtn").disabled=false}};
$("scanBtn").onclick=async()=>{let f=$("photo").files[0];if(!f)return toast("Choose a photo");if(f.size>7*1024*1024)return toast("Image must be under 7 MB");$("scanBtn").disabled=true;try{let image=await new Promise((ok,no)=>{let r=new FileReader();r.onload=()=>ok(r.result);r.onerror=no;r.readAsDataURL(f)});let d=await api("/api/food/scan",{method:"POST",body:JSON.stringify({image})});showItems(d.items,"scanResult",d.notice)}catch(e){$("scanResult").innerHTML=`<p class="notice">${esc(e.message)}</p>`}finally{$("scanBtn").disabled=false}};
async function lookup(code,target){if(!/^\d{8,14}$/.test(code))throw Error("Barcode must contain 8–14 digits");let d=await api("/api/barcode/"+encodeURIComponent(code));showItems(d.items,target,d.notice)}
$("lookupBtn").onclick=async()=>{try{await lookup($("barcode").value.trim(),"barcodeResult")}catch(e){$("barcodeResult").innerHTML=`<p class="notice">${esc(e.message)}</p>`}};
function stopCam(){if(scanTimer)clearTimeout(scanTimer);if(stream)stream.getTracks().forEach(t=>t.stop());stream=null;$("video").style.display="none"}
$("cameraBtn").onclick=async()=>{if(!("BarcodeDetector"in window)){toast("Camera barcode scan unsupported here; enter digits instead.");return}try{stream=await navigator.mediaDevices.getUserMedia({video:{facingMode:"environment"}});let v=$("video");v.srcObject=stream;v.style.display="block";await v.play();let det=new BarcodeDetector({formats:["ean_13","ean_8","upc_a","upc_e"]});let scan=async()=>{if(!stream)return;try{let found=await det.detect(v);if(found.length){$("barcode").value=found[0].rawValue;stopCam();await lookup(found[0].rawValue,"barcodeResult");return}}catch(e){}scanTimer=setTimeout(scan,350)};scan()}catch(e){toast("Camera unavailable. Enter barcode digits.")}};
window.addEventListener("pagehide",stopCam);
$("manualBtn").onclick=()=>{let name=$("mName").value.trim();if(!name)return toast("Enter food name");let ids=["mCal","mPro","mCarb","mFat"],v=ids.map(id=>Math.max(0,+$(id).value||0));add({name,calories:v[0],protein:v[1],carbs:v[2],fats:v[3]});["mName",...ids].forEach(id=>$(id).value="")};
const RECIPES=[["Dal, rice & curd","Lentils, rice and plain curd."],["Paneer veggie wrap","Paneer and vegetables in roti."],["Egg and toast","Eggs, toast and fruit."],["Oats with milk and banana","Oats with milk and banana."],["Rajma rice","Kidney bean curry, rice and salad."],["Chole with roti","Chickpea curry, roti and curd."]];
function recipes(){$("recipeList").innerHTML=RECIPES.map(r=>`<div class="card"><b>${esc(r[0])}</b><p class="muted">${esc(r[1])}</p><button class="btn alt" data-r="${esc(r[0])}">Use in food search</button></div>`).join("");$("recipeList").querySelectorAll("[data-r]").forEach(b=>b.onclick=()=>{page("log");$("foodText").value=b.dataset.r})}
function history(){let keys=Object.keys(db.days).sort().reverse();$("historyList").innerHTML=keys.length?keys.map(k=>{let d=db.days[k],sum=d.meals.reduce((a,m)=>a+(+m.calories||0),0);return `<div class="card"><div class="row"><b>${esc(k)}</b><span class="pill">${d.meals.length} entries</span></div><p class="muted">${n(sum)} kcal estimated · Water check-ins: ${d.water||0}</p>${d.meals.map(m=>`<div class="meal">${esc(m.name)} <small>${n(m.calories)} kcal</small></div>`).join("")}</div>`}).join(""):'<div class="empty">No history yet.</div>'}
$("exportBtn").onclick=()=>{let a=document.createElement("a"),u=URL.createObjectURL(new Blob([JSON.stringify(db,null,2)],{type:"application/json"}));a.href=u;a.download="psh-nutrition-data.json";a.click();URL.revokeObjectURL(u)};
if(db.routine){$("nextMeal").value=db.routine.nextMeal||"";$("routineNote").value=db.routine.note||""}
$("saveRoutine").onclick=()=>{db.routine={nextMeal:$("nextMeal").value,note:$("routineNote").value};save();$("routineSaved").textContent="Saved on this device."};
function bubble(role,text){let e=document.createElement("div");e.className="bubble "+role;e.textContent=text;$("chat").appendChild(e);$("chat").scrollTop=$("chat").scrollHeight}
$("sendCoach").onclick=async()=>{let message=$("coachMsg").value.trim();if(!message)return toast("Write a question");bubble("me",message);$("coachMsg").value="";$("sendCoach").disabled=true;try{let d=await api("/api/coach",{method:"POST",body:JSON.stringify({message,meals:day().meals.map(m=>({name:m.name}))})});bubble("ai",d.reply||"No reply received")}catch(e){bubble("ai",e.message)}finally{$("sendCoach").disabled=false}};
render();if("serviceWorker"in navigator)navigator.serviceWorker.register("/sw.js").catch(()=>{});
})();
</script></body></html>
"""

@app.errorhandler(413)
def upload_too_large(_): return jsonify(error="Image is too large. Choose a smaller file."),413

if __name__ == "__main__":
    app.run(host="0.0.0.0",port=int(os.getenv("PORT","5000")),debug=False)
