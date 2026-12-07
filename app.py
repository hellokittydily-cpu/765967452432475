import os
import re
import json
import hmac
import uuid
import hashlib
import logging
import sqlite3
import smtplib
import subprocess
import ipaddress
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone, date
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from functools import wraps

import dns.resolver
import dns.reversename
import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, Request, HTTPException, Depends, Form, Header
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.templating import Jinja2Templates
from apscheduler.schedulers.background import BackgroundScheduler

load_dotenv()
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("srm")

DB_PATH = os.getenv("DB_PATH", "data/srm.sqlite3")
os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
DASH_USER = os.getenv("DASHBOARD_USER", "admin")
DASH_PASS = os.getenv("DASHBOARD_PASSWORD", "")
API_KEY = os.getenv("SRM_API_KEY", "")
DOMAIN = os.getenv("SENDING_DOMAIN", "").strip().lower()
SENDING_IP = os.getenv("SENDING_IP", "").strip()
FROM_EMAIL = os.getenv("FROM_EMAIL", "").strip()
SMTP_HOST = os.getenv("LOCAL_SMTP_HOST", "127.0.0.1")
SMTP_PORT = int(os.getenv("LOCAL_SMTP_PORT", "25"))
DNSBL_ZONES = [x.strip() for x in os.getenv("DNSBL_ZONES", "").split(",") if x.strip()]
DKIM_SELECTORS = [x.strip() for x in os.getenv("DKIM_SELECTORS", "srm").split(",") if x.strip()]

INITIAL_HOURLY_LIMIT = int(os.getenv("INITIAL_HOURLY_LIMIT", "2"))
MAX_HOURLY_LIMIT = int(os.getenv("MAX_HOURLY_LIMIT", "100"))
MIN_HOURLY_LIMIT = int(os.getenv("MIN_HOURLY_LIMIT", "1"))
INITIAL_DAILY_CAP = int(os.getenv("INITIAL_DAILY_CAP", "10"))
MAX_DAILY_CAP = int(os.getenv("MAX_DAILY_CAP", "2000"))
RAMP_MULTIPLIER = float(os.getenv("RAMP_MULTIPLIER", "1.5"))
RAMP_MIN_SENT = int(os.getenv("RAMP_MIN_SENT", "10"))
WARN_HARD_BOUNCE = float(os.getenv("WARNING_HARD_BOUNCE_RATE", "0.02"))
PAUSE_HARD_BOUNCE = float(os.getenv("PAUSE_HARD_BOUNCE_RATE", "0.05"))
WARN_COMPLAINT = float(os.getenv("WARNING_COMPLAINT_RATE", "0.001"))
PAUSE_COMPLAINT = float(os.getenv("PAUSE_COMPLAINT_RATE", "0.003"))
POSTFIX_LOG = os.getenv("POSTFIX_LOG", "/var/log/mail.log")

security = HTTPBasic()
templates = Jinja2Templates(directory="templates")
app = FastAPI(title="SMTP Reputation Manager", version="2.0.0")
scheduler = BackgroundScheduler(timezone="UTC")


def now():
    return datetime.now(timezone.utc)

def now_iso():
    return now().isoformat()

@contextmanager
def db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def init_db():
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS events(
            id INTEGER PRIMARY KEY AUTOINCREMENT, provider TEXT NOT NULL, event_id TEXT,
            event_type TEXT NOT NULL, recipient TEXT, message_id TEXT, detail TEXT,
            created_at TEXT NOT NULL, raw_json TEXT)""")
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_event_dedupe ON events(provider,event_id) WHERE event_id IS NOT NULL")
        c.execute("""CREATE TABLE IF NOT EXISTS checks(
            id INTEGER PRIMARY KEY AUTOINCREMENT, check_type TEXT NOT NULL, status TEXT NOT NULL,
            details TEXT NOT NULL, created_at TEXT NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS settings(
            key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS alerts(
            id INTEGER PRIMARY KEY AUTOINCREMENT, level TEXT NOT NULL, message TEXT NOT NULL,
            created_at TEXT NOT NULL, acknowledged INTEGER NOT NULL DEFAULT 0)""")
        c.execute("""CREATE TABLE IF NOT EXISTS outbound_queue(
            id INTEGER PRIMARY KEY AUTOINCREMENT, recipient TEXT NOT NULL, subject TEXT NOT NULL,
            text_body TEXT NOT NULL, html_body TEXT, message_id TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL DEFAULT 'queued', created_at TEXT NOT NULL,
            sent_at TEXT, last_error TEXT, postfix_queue_id TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS postfix_queue_ids(
            queue_id TEXT PRIMARY KEY, message_id TEXT NOT NULL)""")
        defaults = {
            "hourly_limit": INITIAL_HOURLY_LIMIT,
            "daily_cap": INITIAL_DAILY_CAP,
            "sending_paused": 0,
            "last_ramp_date": "",
            "last_postfix_log_size": 0,
        }
        for k, v in defaults.items():
            c.execute("INSERT OR IGNORE INTO settings(key,value,updated_at) VALUES(?,?,?)",
                      (k, str(v), now_iso()))

def setting(key, default=""):
    with db() as c:
        r = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return r["value"] if r else str(default)

def set_setting(key, value):
    with db() as c:
        c.execute("""INSERT INTO settings(key,value,updated_at) VALUES(?,?,?)
        ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at""",
                  (key, str(value), now_iso()))

def auth(credentials: HTTPBasicCredentials = Depends(security)):
    import secrets
    if not secrets.compare_digest(credentials.username, DASH_USER) or not secrets.compare_digest(credentials.password, DASH_PASS):
        raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Basic"})
    return credentials.username

def require_api_key(x_srm_api_key: str = Header(default="")):
    if not API_KEY or not hmac.compare_digest(x_srm_api_key, API_KEY):
        raise HTTPException(401, "Invalid or missing X-SRM-API-Key")
    return True

def telegram(message, level="INFO"):
    token, chat = os.getenv("TELEGRAM_BOT_TOKEN", ""), os.getenv("TELEGRAM_CHAT_ID", "")
    if not token or not chat:
        return
    try:
        with httpx.Client(timeout=8) as client:
            client.post(f"https://api.telegram.org/bot{token}/sendMessage",
                        json={"chat_id": chat, "text": f"[SRM {level}] {message}"}).raise_for_status()
    except Exception:
        log.exception("Telegram notification failed")

def alert(level, message):
    with db() as c:
        c.execute("INSERT INTO alerts(level,message,created_at) VALUES(?,?,?)",
                  (level, message, now_iso()))
    telegram(message, level.upper())

def save_event(provider, event_type, event_id=None, recipient=None, message_id=None, detail="", raw=None):
    with db() as c:
        try:
            c.execute("""INSERT INTO events(provider,event_id,event_type,recipient,message_id,detail,created_at,raw_json)
                         VALUES(?,?,?,?,?,?,?,?)""",
                      (provider, str(event_id) if event_id is not None else None, event_type.lower(),
                       recipient, message_id, str(detail)[:1000], now_iso(),
                       json.dumps(raw, ensure_ascii=False)[:10000] if raw is not None else None))
        except sqlite3.IntegrityError:
            return False
    return True

def get_metrics(hours=24):
    since = (now() - timedelta(hours=hours)).isoformat()
    with db() as c:
        rows = c.execute("SELECT event_type,COUNT(*) n FROM events WHERE created_at>=? GROUP BY event_type", (since,)).fetchall()
    counts = {r["event_type"]: r["n"] for r in rows}
    delivered = counts.get("delivered", 0)
    accepted = counts.get("accepted", 0) + counts.get("remote_accepted", 0)
    hard = counts.get("hard_bounce", 0)
    soft = counts.get("soft_bounce", 0)
    complaints = counts.get("complaint", 0)
    denominator = max(delivered + accepted + hard + soft, 1)
    return {
        "delivered": delivered, "accepted": accepted, "hard_bounce": hard,
        "soft_bounce": soft, "complaints": complaints, "total": sum(counts.values()),
        "hard_bounce_rate": hard / denominator, "complaint_rate": complaints / denominator,
        "counts": counts
    }

def queue_counts():
    today = now().date().isoformat()
    since_hour = (now() - timedelta(hours=1)).isoformat()
    with db() as c:
        queued = c.execute("SELECT COUNT(*) n FROM outbound_queue WHERE status='queued'").fetchone()["n"]
        sent_today = c.execute("SELECT COUNT(*) n FROM outbound_queue WHERE status IN ('submitted','remote_accepted') AND sent_at LIKE ?", (today + "%",)).fetchone()["n"]
        sent_hour = c.execute("SELECT COUNT(*) n FROM outbound_queue WHERE status IN ('submitted','remote_accepted') AND sent_at>=?", (since_hour,)).fetchone()["n"]
        failed = c.execute("SELECT COUNT(*) n FROM outbound_queue WHERE status='failed' AND created_at>=?", ((now()-timedelta(hours=24)).isoformat(),)).fetchone()["n"]
    return {"queued": queued, "sent_today": sent_today, "sent_hour": sent_hour, "failed_24h": failed}

def evaluate_health():
    m = get_metrics(24)
    current = int(setting("hourly_limit", INITIAL_HOURLY_LIMIT))
    paused = setting("sending_paused", "0") == "1"
    if m["total"] < 10:
        return
    if m["complaint_rate"] >= PAUSE_COMPLAINT or m["hard_bounce_rate"] >= PAUSE_HARD_BOUNCE:
        if not paused:
            set_setting("sending_paused", "1")
            alert("critical", "Автоматическая пауза: превышен порог жалоб или hard bounce. Проверьте источник и список адресов.")
        return
    if m["complaint_rate"] >= WARN_COMPLAINT or m["hard_bounce_rate"] >= WARN_HARD_BOUNCE:
        reduced = max(MIN_HOURLY_LIMIT, int(current * 0.5))
        if reduced < current:
            set_setting("hourly_limit", reduced)
            alert("warning", f"Скорость снижена: {current} -> {reduced} писем/час.")

def warmup_ramp():
    """Increase caps only after a day with enough real transactional messages and no adverse events."""
    today = now().date()
    if setting("last_ramp_date", "") == today.isoformat():
        return
    yesterday = (today - timedelta(days=1)).isoformat()
    start = yesterday + "T00:00:00"
    end = today.isoformat() + "T00:00:00"
    with db() as c:
        sent = c.execute("""SELECT COUNT(*) n FROM outbound_queue
            WHERE status IN ('submitted','remote_accepted') AND sent_at>=? AND sent_at<?""", (start, end)).fetchone()["n"]
        adverse = c.execute("""SELECT COUNT(*) n FROM events
            WHERE created_at>=? AND created_at<? AND event_type IN ('hard_bounce','complaint')""", (start, end)).fetchone()["n"]
    set_setting("last_ramp_date", today.isoformat())
    if setting("sending_paused", "0") == "1" or sent < RAMP_MIN_SENT or adverse:
        return
    old_daily = int(setting("daily_cap", INITIAL_DAILY_CAP))
    old_hourly = int(setting("hourly_limit", INITIAL_HOURLY_LIMIT))
    new_daily = min(MAX_DAILY_CAP, max(old_daily + 1, int(old_daily * RAMP_MULTIPLIER)))
    new_hourly = min(MAX_HOURLY_LIMIT, max(old_hourly + 1, int(old_hourly * 1.25)))
    if new_daily > old_daily:
        set_setting("daily_cap", new_daily)
        set_setting("hourly_limit", new_hourly)
        alert("info", f"Автопрогрев: вчера отправлено {sent} реальных писем без зарегистрированных hard bounce/complaints. Лимиты: {new_daily}/день, {new_hourly}/час.")

def dns_check():
    if not DOMAIN:
        result = {"error": "SENDING_DOMAIN not configured"}
        save_check("dns", "warning", result)
        return result
    result = {"domain": DOMAIN, "spf": [], "dmarc": [], "dkim": {}, "mx": [], "errors": []}
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5
    def txt(name):
        out = []
        for rr in resolver.resolve(name, "TXT", lifetime=5):
            out.append("".join(x.decode() if isinstance(x, bytes) else str(x) for x in rr.strings))
        return out
    try:
        result["spf"] = [x for x in txt(DOMAIN) if x.lower().startswith("v=spf1")]
    except Exception as e: result["errors"].append(f"SPF: {e}")
    try: result["dmarc"] = txt(f"_dmarc.{DOMAIN}")
    except Exception as e: result["errors"].append(f"DMARC: {e}")
    try: result["mx"] = [str(x.exchange).rstrip(".") for x in resolver.resolve(DOMAIN, "MX", lifetime=5)]
    except Exception: pass
    for selector in DKIM_SELECTORS:
        name = f"{selector}._domainkey.{DOMAIN}"
        try:
            txt(name); result["dkim"][selector] = "present"
        except Exception:
            try: resolver.resolve(name, "CNAME", lifetime=3); result["dkim"][selector] = "CNAME present"
            except Exception: result["dkim"][selector] = "not found"
    status = "ok" if result["spf"] and result["dmarc"] and any(v != "not found" for v in result["dkim"].values()) else "warning"
    save_check("dns", status, result)
    return result

def ip_check():
    result = {"ip": SENDING_IP, "ptr": [], "forward_confirmed": False, "dnsbl": {}, "errors": []}
    if not SENDING_IP:
        result["errors"].append("SENDING_IP is not configured")
        save_check("ip", "warning", result); return result
    try:
        ip = ipaddress.ip_address(SENDING_IP)
        ptr_name = dns.reversename.from_address(str(ip))
        ptrs = [str(x).rstrip(".") for x in dns.resolver.resolve(ptr_name, "PTR", lifetime=5)]
        result["ptr"] = ptrs
        for host in ptrs:
            try:
                records = {str(x) for x in dns.resolver.resolve(host, "A", lifetime=5)}
                if str(ip) in records: result["forward_confirmed"] = True
            except Exception: pass
        for zone in DNSBL_ZONES:
            query = ".".join(reversed(str(ip).split("."))) + "." + zone
            try:
                dns.resolver.resolve(query, "A", lifetime=4); result["dnsbl"][zone] = "listed"
            except dns.resolver.NXDOMAIN: result["dnsbl"][zone] = "not listed"
            except dns.resolver.NoAnswer: result["dnsbl"][zone] = "no answer"
            except Exception as e: result["dnsbl"][zone] = f"lookup error: {e}"
    except Exception as e: result["errors"].append(str(e))
    status = "ok" if result["ptr"] and result["forward_confirmed"] and not any(v == "listed" for v in result["dnsbl"].values()) else "warning"
    save_check("ip", status, result)
    return result

def save_check(kind, status, details):
    with db() as c:
        c.execute("INSERT INTO checks(check_type,status,details,created_at) VALUES(?,?,?,?)",
                  (kind, status, json.dumps(details, ensure_ascii=False), now_iso()))

def postfix_log_check():
    """Correlate Postfix queue log lines with the Message-ID created by SRM."""
    try:
        with open(POSTFIX_LOG, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()[-5000:]
    except Exception:
        return
    qid_to_mid = {}
    for line in lines:
        m = re.search(r"postfix/cleanup\[\d+\]: ([A-F0-9]+): message-id=<([^>]+)>", line)
        if m:
            qid, mid = m.group(1), m.group(2)
            qid_to_mid[qid] = mid
            with db() as c:
                c.execute("INSERT OR IGNORE INTO postfix_queue_ids(queue_id,message_id) VALUES(?,?)", (qid, mid))
    for line in lines:
        m = re.search(r"postfix/(?:smtp|lmtp)\[\d+\]: ([A-F0-9]+): to=<([^>]+)>.*status=(sent|deferred|bounced)", line)
        if not m: continue
        qid, recipient, status = m.groups()
        with db() as c:
            row = c.execute("SELECT message_id FROM postfix_queue_ids WHERE queue_id=?", (qid,)).fetchone()
            if not row: continue
            mid = row["message_id"]
            q = c.execute("SELECT id,status FROM outbound_queue WHERE message_id=?", (mid,)).fetchone()
            if not q: continue
            event_type = {"sent": "remote_accepted", "deferred": "deferred", "bounced": "hard_bounce"}[status]
            ev_id = hashlib.sha256(line.strip().encode()).hexdigest()
            inserted = save_event("postfix", event_type, ev_id, recipient, mid, line.strip(), None)
            if status == "sent":
                c.execute("UPDATE outbound_queue SET status='remote_accepted' WHERE id=?", (q["id"],))
            elif status == "bounced":
                c.execute("UPDATE outbound_queue SET status='failed',last_error=? WHERE id=?", (line.strip()[:500], q["id"]))
            elif status == "deferred":
                c.execute("UPDATE outbound_queue SET last_error=? WHERE id=?", (line.strip()[:500], q["id"]))
            if inserted and status == "bounced":
                alert("warning", f"Postfix зафиксировал постоянный отказ для {recipient}.")
    evaluate_health()

def send_one(row):
    if not FROM_EMAIL or "@" not in FROM_EMAIL:
        raise RuntimeError("FROM_EMAIL is not configured")
    msg = EmailMessage()
    msg["From"] = FROM_EMAIL
    msg["To"] = row["recipient"]
    msg["Subject"] = row["subject"]
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = f"<{row['message_id']}>"
    msg["X-SRM-Queue-ID"] = str(row["id"])
    msg.set_content(row["text_body"])
    if row["html_body"]:
        msg.add_alternative(row["html_body"], subtype="html")
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20) as smtp:
        smtp.ehlo()
        smtp.send_message(msg, from_addr=FROM_EMAIL, to_addrs=[row["recipient"]])

def process_queue():
    if setting("sending_paused", "0") == "1":
        return
    counts = queue_counts()
    hourly = int(setting("hourly_limit", INITIAL_HOURLY_LIMIT))
    daily = int(setting("daily_cap", INITIAL_DAILY_CAP))
    if counts["queued"] < 1 or counts["sent_today"] >= daily or counts["sent_hour"] >= hourly:
        return
    with db() as c:
        last = c.execute("SELECT sent_at FROM outbound_queue WHERE status IN ('submitted','remote_accepted') ORDER BY sent_at DESC LIMIT 1").fetchone()
        row = c.execute("SELECT * FROM outbound_queue WHERE status='queued' ORDER BY id LIMIT 1").fetchone()
    if not row: return
    min_gap = max(1, int(3600 / max(1, hourly)))
    if last and last["sent_at"]:
        try:
            if (now() - datetime.fromisoformat(last["sent_at"])).total_seconds() < min_gap:
                return
        except Exception: pass
    with db() as c:
        c.execute("UPDATE outbound_queue SET status='sending' WHERE id=? AND status='queued'", (row["id"],))
    try:
        send_one(row)
        with db() as c:
            c.execute("UPDATE outbound_queue SET status='submitted',sent_at=?,last_error=NULL WHERE id=?",
                      (now_iso(), row["id"]))
        save_event("srm", "accepted", f"queue-{row['id']}", row["recipient"], row["message_id"], "Accepted by local Postfix")
    except Exception as e:
        with db() as c:
            c.execute("UPDATE outbound_queue SET status='failed',last_error=? WHERE id=?", (str(e)[:500], row["id"]))
        alert("critical", f"Не удалось передать письмо в Postfix (queue #{row['id']}): {e}")
    evaluate_health()

def run_checks():
    try:
        dns_check()
        ip_check()
        postfix_log_check()
        warmup_ramp()
        evaluate_health()
        process_queue()
    except Exception:
        log.exception("Scheduled SRM task failed")

@app.on_event("startup")
def startup():
    init_db()
    scheduler.add_job(run_checks, "interval", seconds=30, id="main", replace_existing=True, max_instances=1)
    scheduler.add_job(process_queue, "interval", seconds=10, id="queue", replace_existing=True, max_instances=1)
    scheduler.start()
    log.info("SRM v2 started")

@app.on_event("shutdown")
def shutdown():
    if scheduler.running: scheduler.shutdown(wait=False)

@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, _: str = Depends(auth)):
    m = get_metrics(24); q = queue_counts()
    with db() as c:
        events = c.execute("SELECT * FROM events ORDER BY id DESC LIMIT 25").fetchall()
        checks = c.execute("SELECT * FROM checks ORDER BY id DESC LIMIT 8").fetchall()
        alerts = c.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 12").fetchall()
        queue = c.execute("SELECT * FROM outbound_queue ORDER BY id DESC LIMIT 15").fetchall()
    return templates.TemplateResponse("dashboard.html", {
        "request": request, "metrics": m, "events": events, "checks": checks, "alerts": alerts,
        "queue": queue, "domain": DOMAIN, "ip": SENDING_IP, "from_email": FROM_EMAIL,
        "hourly": int(setting("hourly_limit", INITIAL_HOURLY_LIMIT)),
        "daily_cap": int(setting("daily_cap", INITIAL_DAILY_CAP)),
        "paused": setting("sending_paused", "0") == "1", "counts": q
    })

@app.post("/admin/check")
def manual_check(_: str = Depends(auth)):
    run_checks(); return RedirectResponse("/", status_code=303)

@app.post("/admin/pause")
def pause(_: str = Depends(auth)):
    set_setting("sending_paused", "1"); alert("warning", "Отправка поставлена на паузу вручную."); return RedirectResponse("/", status_code=303)

@app.post("/admin/resume")
def resume(_: str = Depends(auth)):
    set_setting("sending_paused", "0"); alert("info", "Отправка возобновлена вручную. Убедитесь, что причина остановки устранена."); return RedirectResponse("/", status_code=303)

@app.post("/admin/limit")
def change_limit(limit: int = Form(...), _: str = Depends(auth)):
    if limit < MIN_HOURLY_LIMIT or limit > MAX_HOURLY_LIMIT: raise HTTPException(400, "Hourly limit out of range")
    set_setting("hourly_limit", limit); alert("info", f"Лимит установлен вручную: {limit}/час."); return RedirectResponse("/", status_code=303)

@app.post("/admin/daily-cap")
def change_daily_cap(limit: int = Form(...), _: str = Depends(auth)):
    if limit < 1 or limit > MAX_DAILY_CAP: raise HTTPException(400, "Daily cap out of range")
    set_setting("daily_cap", limit); alert("info", f"Дневной лимит установлен вручную: {limit}/день."); return RedirectResponse("/", status_code=303)

@app.post("/admin/ack/{alert_id}")
def acknowledge(alert_id: int, _: str = Depends(auth)):
    with db() as c: c.execute("UPDATE alerts SET acknowledged=1 WHERE id=?", (alert_id,))
    return RedirectResponse("/", status_code=303)

@app.get("/api/health")
def health(_: str = Depends(auth)):
    return {"ok": True, "domain": DOMAIN, "ip": SENDING_IP,
            "sending_paused": setting("sending_paused", "0") == "1",
            "hourly_limit": int(setting("hourly_limit", INITIAL_HOURLY_LIMIT)),
            "daily_limit": int(setting("daily_cap", INITIAL_DAILY_CAP)),
            "queue": queue_counts(), "metrics_24h": get_metrics(24)}

@app.post("/api/send")
async def api_send(request: Request, _: bool = Depends(require_api_key)):
    """Queue one real transactional notification. One recipient; no bulk/BCC interface."""
    try: data = await request.json()
    except Exception: raise HTTPException(400, "Expected JSON")
    recipient = str(data.get("to", "")).strip()
    subject = str(data.get("subject", "")).strip()
    text_body = str(data.get("text", "")).strip()
    html_body = str(data.get("html", "")).strip() or None
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", recipient): raise HTTPException(400, "Invalid recipient")
    if not subject or len(subject) > 200: raise HTTPException(400, "Subject is required (max 200 chars)")
    if not text_body and not html_body: raise HTTPException(400, "Text or HTML body is required")
    if len(text_body) > 50000 or (html_body and len(html_body) > 100000): raise HTTPException(413, "Message body too large")
    if setting("sending_paused", "0") == "1": raise HTTPException(503, "Sending is paused by SRM")
    if not FROM_EMAIL: raise HTTPException(503, "FROM_EMAIL is not configured")
    mid = f"srm.{uuid.uuid4().hex}@{DOMAIN or 'localhost'}"
    with db() as c:
        cur = c.execute("""INSERT INTO outbound_queue(recipient,subject,text_body,html_body,message_id,status,created_at)
            VALUES(?,?,?,?,?,'queued',?)""", (recipient, subject, text_body, html_body, mid, now_iso()))
        queue_id = cur.lastrowid
    return {"queued": True, "queue_id": queue_id, "message_id": mid, "status": "queued"}

@app.post("/webhooks/smtp-event")
async def smtp_event(request: Request, _: bool = Depends(require_api_key)):
    data = await request.json()
    allowed = {"delivered", "hard_bounce", "soft_bounce", "complaint"}
    event_type = str(data.get("event_type", "")).lower()
    if event_type not in allowed: raise HTTPException(400, "Unsupported event_type")
    save_event("smtp-webhook", event_type, data.get("event_id") or uuid.uuid4().hex,
               data.get("recipient"), data.get("message_id"), data.get("detail", ""), data)
    evaluate_health()
    if event_type in ("hard_bounce", "complaint"):
        alert("warning", f"Получено событие {event_type} для {data.get('recipient','unknown')}")
    return {"received": True}

@app.get("/api/queue")
def api_queue(_: str = Depends(auth)):
    with db() as c:
        rows = c.execute("SELECT id,recipient,subject,status,created_at,sent_at,last_error FROM outbound_queue ORDER BY id DESC LIMIT 100").fetchall()
    return {"items": [dict(x) for x in rows]}
