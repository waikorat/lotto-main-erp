from fastapi import FastAPI, Form, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, PlainTextResponse, Response
from starlette.concurrency import run_in_threadpool
from jinja2 import Template as _JinjaTemplate
import psycopg2
from datetime import datetime, timedelta
import itertools
import re
import os
import html
import time
import asyncio
from urllib.parse import urlencode, quote, parse_qsl

import common  # โมดูลกลาง — ต้องอยู่โฟลเดอร์เดียวกับไฟล์นี้ (ตั้ง DB_URI / SECRET_KEY ใน environment variable)


def Template(source):
    """Jinja Template ที่เปิด autoescape (กัน XSS) — ใช้แทน jinja2.Template เดิมโดยไม่ต้องแก้จุดที่เรียกใช้"""
    return _JinjaTemplate(source, autoescape=True)


app = FastAPI(title="Lotto ERP Full Enterprise Cloud", debug=False, docs_url=None, redoc_url=None, openapi_url=None)

# ===== ตั้งค่าฐานข้อมูล (ค่ามาจาก environment variable DB_URI เท่านั้น) =====
DB_URI = common.DB_URI
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "0") == "1"


def connect_db():
    return psycopg2.connect(DB_URI)


# ฟังก์ชันดึงเวลาไทย (UTC+7)
def get_thai_time():
    return common.get_thai_time()


def _q(v):
    """encode ค่าสำหรับใส่ใน URL"""
    return quote(str(v), safe="")


def route_error(e=None):
    """แทนการกลืน error เงียบๆ (except: pass เดิม) — บันทึกลง log และแจ้งผู้ใช้"""
    import traceback
    traceback.print_exc()
    return HTMLResponse(
        "<div style='font-family:sans-serif;max-width:560px;margin:60px auto;text-align:center'>"
        "<h3>⚠️ เกิดข้อผิดพลาดในระบบ</h3>"
        "<p>รายการนี้ไม่ได้ถูกบันทึก กรุณาลองใหม่อีกครั้ง หากยังเป็นอยู่ให้แจ้งผู้ดูแลระบบ</p>"
        "<a href='javascript:history.back()'>⬅ ย้อนกลับ</a></div>", status_code=500)


# ============================================================ Session + สิทธิ์การเข้าถึง (ASGI middleware)
# หลักการ: ทุกคำขอ (ยกเว้น /login, /logout, /) ต้องมี cookie session ที่ลงลายเซ็นถูกต้อง
# แล้ว middleware จะ "เขียนทับ" พารามิเตอร์ user / username ในคำขอด้วยชื่อผู้ใช้จาก session เสมอ
# -> ต่อให้ใครแก้ URL เป็น ?user=admin ระบบก็ยังเห็นเป็นคนที่ล็อกอินจริง

_PUBLIC_PATHS = {"/", "/login", "/logout"}
_PUBLIC_PREFIXES = ("/webhook/", "/bill-img/")      # เรียกจากแพลตฟอร์มแชท/รูปบิล — ตรวจด้วยลายเซ็น/โทเค็นของตัวเอง
_ADMIN_ONLY = {
    "/create-campaign", "/update-campaign", "/toggle-campaign",
    "/blocked-numbers", "/save-blocked", "/update-blocked", "/delete-blocked", "/clear-blocked",
    "/results", "/save-results", "/audit-all", "/db-inspector",
    "/system-reset", "/execute-system-reset", "/backup", "/backup/download", "/backup/import",
}
_MANAGER_ONLY = {"/users", "/save-user-level"}
_MUTATING_GET = {"/toggle-campaign", "/delete-blocked", "/clear-blocked", "/delete-draft-item", "/clear-draft"}
_MAX_FORM_BYTES = 1_000_000


def _load_session_user(token):
    try:
        with common.db() as conn:
            me = common.get_session_user(conn.cursor(), token)
        return ("ok", me) if me else ("anon", None)
    except Exception as e:
        print("session lookup error:", e)
        return ("error", None)


async def _send_redirect(send, location):
    await send({"type": "http.response.start", "status": 303,
                "headers": [(b"location", location.encode("ascii", "ignore")), (b"content-length", b"0")]})
    await send({"type": "http.response.body", "body": b""})


async def _send_text(send, code, text):
    body = text.encode("utf-8")
    await send({"type": "http.response.start", "status": code,
                "headers": [(b"content-type", b"text/plain; charset=utf-8"), (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})


async def _read_body(receive):
    chunks, size = [], 0
    while True:
        msg = await receive()
        if msg["type"] != "http.request":
            break
        part = msg.get("body", b"")
        size += len(part)
        if size > _MAX_FORM_BYTES:
            return None
        chunks.append(part)
        if not msg.get("more_body"):
            break
    return b"".join(chunks)


class SessionAuthMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["path"] in _PUBLIC_PATHS or scope["path"].startswith(_PUBLIC_PREFIXES):
            return await self.app(scope, receive, send)
        path, method = scope["path"], scope["method"]

        def header(name):
            for k, v in scope["headers"]:
                if k == name:
                    return v.decode("latin-1")
            return ""

        # 1) ตรวจ cookie session
        cookie = "; ".join(v.decode("latin-1") for k, v in scope["headers"] if k == b"cookie")
        token = None
        for part in cookie.split(";"):
            k, _, v = part.strip().partition("=")
            if k == common.SESSION_COOKIE:
                token = v.strip().strip('"')
        state, me = await asyncio.get_running_loop().run_in_executor(None, _load_session_user, token)
        if state == "error":
            return await _send_text(send, 503, "ระบบฐานข้อมูลไม่พร้อมใช้งานชั่วคราว กรุณาลองใหม่อีกครั้ง")
        if state == "anon":
            return await _send_redirect(send, "/login?" + urlencode({"error": "กรุณาเข้าสู่ระบบ"}))

        # 2) กันคำขอข้ามเว็บไซต์ (CSRF) — เบราว์เซอร์สมัยใหม่ส่ง Sec-Fetch-Site มาให้
        if header(b"sec-fetch-site") == "cross-site" and (method not in ("GET", "HEAD") or path in _MUTATING_GET):
            return await _send_text(send, 403, "คำขอถูกปฏิเสธ (cross-site)")

        # 3) สิทธิ์ตามบทบาท
        role, uname = me["role"], me["username"]
        if (path in _ADMIN_ONLY and role != "Admin") or (path in _MANAGER_ONLY and role not in common.MANAGER_ROLES):
            return await _send_redirect(send, "/campaigns?" + urlencode({"user": uname, "error": "คุณไม่มีสิทธิ์ใช้งานส่วนนี้"}))

        # 4) เขียนทับ user / username ด้วยชื่อจาก session
        scope = dict(scope)
        qs = parse_qsl(scope.get("query_string", b"").decode("utf-8", "replace"), keep_blank_values=True)
        qs = [(k, v) for k, v in qs if k not in ("user", "username")] + [("user", uname)]
        scope["query_string"] = urlencode(qs).encode("ascii")

        if method == "POST" and header(b"content-type").lower().startswith("application/x-www-form-urlencoded"):
            body = await _read_body(receive)
            if body is None:
                return await _send_text(send, 413, "ข้อมูลที่ส่งมามีขนาดใหญ่เกินไป")
            pairs = parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True)
            pairs = [(k, v) for k, v in pairs if k not in ("user", "username")] + [("user", uname), ("username", uname)]
            new_body = urlencode(pairs).encode("ascii")
            scope["headers"] = [(k, v) for k, v in scope["headers"] if k != b"content-length"] + \
                               [(b"content-length", str(len(new_body)).encode())]
            sent = {"done": False}

            async def replay():
                if not sent["done"]:
                    sent["done"] = True
                    return {"type": "http.request", "body": new_body, "more_body": False}
                return await receive()

            return await self.app(scope, replay, send)
        return await self.app(scope, receive, send)


app.add_middleware(SessionAuthMiddleware)


@app.on_event("startup")
def startup_db():
    try:
        print("common.py build:", common.BUILD)
        common.run_migrations()
    except Exception as e:
        print("Startup DB Init Warning:", e)

# ================= Helper Functions =================

def split_draw(draw):
    """'หวยลาว งวด 16 ตุลาคม 2026' -> ('หวยลาว', '16 ตุลาคม 2026')   ถ้าไม่มีคำว่า งวด -> ('', draw)"""
    draw = (draw or "").strip()
    if " งวด " in draw:
        name, d = draw.split(" งวด ", 1)
        return name.strip(), d.strip()
    if "งวด " in draw:
        return "", draw.split("งวด ", 1)[1].strip()
    return "", draw


def parse_selected(selected):
    """'12|ชื่อ|Customer' -> ('12', 'ชื่อ', 'Customer') หรือ None ถ้ารูปแบบผิด"""
    parts = (selected or "").split("|")
    if len(parts) < 3 or parts[2] not in ("Customer", "User") or not parts[0].isdigit():
        return None
    return parts[0], parts[1], parts[2]


def back_to_buy(user, draw, selected, **kw):
    q = {"user": user, "draw": draw, "selected": selected}
    q.update({k: v for k, v in kw.items() if v})
    return RedirectResponse(url="/buy?" + urlencode(q), status_code=303)


def can_use_target(c, user, role, c_id, c_type):
    """บันทึกโพยได้เฉพาะลูกค้า/บัญชีสายงานที่ผู้ใช้คนนี้เป็นผู้สร้างเอง (ทุกบทบาท รวมแอดมิน) — ตรงกับรายชื่อในหน้าคีย์โพย"""
    try:
        cid = int(c_id)
    except (TypeError, ValueError):
        return False
    if c_type == "Customer":
        c.execute("SELECT 1 FROM Customers WHERE id=%s AND LOWER(owner_username)=LOWER(%s)", (cid, user))
    elif c_type == "User":
        return common.is_direct_child(c, common.get_user(c, user), cid)
    else:
        return False
    return bool(c.fetchone())


def get_blocked_display_data(draw_date, lotto_name=None):
    try:
        with common.db() as conn:
            return common.get_blocked_display(conn.cursor(), lotto_name or "", draw_date)
    except Exception as e:
        print("get_blocked_display_data error:", e)
        return "", "", ""


def get_current_campaign_close_time(draw_date, lotto_name=None):
    if not draw_date or draw_date == "เลือกงวด":
        return None
    try:
        with common.db() as conn:
            c = conn.cursor()
            like = f"%{common.like_escape(draw_date)}%"
            if lotto_name:
                c.execute("SELECT close_time FROM LotteryCampaigns WHERE lotto_name=%s AND (draw_date = %s OR draw_date ILIKE %s) "
                          "ORDER BY id DESC LIMIT 1", (lotto_name, draw_date, like))
            else:
                c.execute("SELECT close_time FROM LotteryCampaigns WHERE draw_date = %s OR draw_date ILIKE %s "
                          "ORDER BY id DESC LIMIT 1", (draw_date, like))
            res = c.fetchone()
        return res[0] if res and res[0] else None
    except Exception:
        return None

# ================= HTML Templates =================

LAYOUT = """
<!DOCTYPE html>
<html lang="th">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Lotto ERP - ระบบบริหารจัดการหวย</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
    <style>
        body { background-color: #f0f2f5; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; overflow-x: hidden; }
        .top-navbar { background-color: #1a1a1a; color: white; padding: 8px 15px; display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid #ffc107; }
        .top-nav-links { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
        .top-nav-links a { background-color: #ffc107; color: #000; font-weight: bold; padding: 5px 12px; border-radius: 4px; text-decoration: none; font-size: 0.9rem; transition: 0.2s; }
        .top-nav-links a:hover { background-color: #e0a800; }
        .ticker-banner { background-color: #dc3545; color: white; text-align: center; padding: 6px; font-weight: bold; font-size: 0.95rem; display: flex; justify-content: center; gap: 20px; align-items: center; }
        .main-wrapper { display: flex; min-height: calc(100vh - 100px); }
        .sidebar { width: 260px; background-color: #1a1a1a; color: white; border-right: 2px solid #ffc107; padding: 15px 10px; flex-shrink: 0; }
        .user-profile-box { background-color: #2b2b2b; border: 1px solid #ffc107; border-radius: 6px; text-align: center; padding: 12px; margin-bottom: 20px; }
        .sidebar-section-title { color: #ffc107; font-weight: bold; font-size: 0.95rem; margin-top: 15px; margin-bottom: 8px; border-bottom: 1px solid #444; padding-bottom: 4px; }
        .sidebar-menu-item { display: block; color: #fff; text-decoration: none; padding: 6px 10px; border-radius: 4px; font-size: 0.9rem; margin-bottom: 3px; }
        .sidebar-menu-item:hover { background-color: #333; color: #ffc107; }
        .content-area { flex-grow: 1; background-color: #ffffff; padding: 20px; box-shadow: inset 0 0 10px rgba(0,0,0,0.05); }
        .countdown-badge { background-color: #ffc107; color: #000; padding: 3px 10px; border-radius: 4px; font-weight: bold; font-family: monospace; }
    </style>
    <script>
        function updateClock() {
            const now = new Date();
            const hours = String(now.getHours()).padStart(2, '0');
            const minutes = String(now.getMinutes()).padStart(2, '0');
            const seconds = String(now.getSeconds()).padStart(2, '0');
            const day = String(now.getDate()).padStart(2, '0');
            const month = String(now.getMonth() + 1).padStart(2, '0');
            const year = now.getFullYear();
            document.getElementById('live-clock').innerText = `${day}/${month}/${year} ${hours}:${minutes}:${seconds}`;
        }
        setInterval(updateClock, 1000);
        window.onload = updateClock;

        function startCountdown(targetTimeStr) {
            if (!targetTimeStr) return;
            const targetTime = new Date(targetTimeStr).getTime();
            function timer() {
                const now = new Date().getTime();
                const distance = targetTime - now;
                const el = document.getElementById('countdown-timer');
                if (!el) return;
                if (distance < 0) {
                    el.innerHTML = "🔴 ปิดรับแทงแล้ว / รอผล";
                    el.className = "badge bg-warning text-dark px-2 py-1";
                    return;
                }
                const hours = Math.floor((distance % (1000 * 60 * 60 * 24)) / (1000 * 60 * 60));
                const minutes = Math.floor((distance % (1000 * 60 * 60)) / (1000 * 60));
                const seconds = Math.floor((distance % (1000 * 60)) / 1000);
                el.innerHTML = `⏱️ เหลือเวลาเปิดรับ: ${hours}ชม. ${minutes}น. ${seconds}วิ.`;
            }
            setInterval(timer, 1000);
            timer();
        }
    </script>
</head>
<body>
    <div class="top-navbar">
        <div class="fw-bold fs-5 text-warning">
            Lotto ERP | งวด: <span class="text-white">{{ draw_date }}</span> | User: <b>{{ username }} ({{ role }})</b>
        </div>
        <div class="top-nav-links">
            <a href="/dashboard?user={{ username }}&draw={{ draw_date|urlencode }}">📊 แดชบอร์ด</a>
            <a href="/buy?user={{ username }}&draw={{ draw_date|urlencode }}">🛒 บันทึกโพย</a>
            <a href="/live-sales?user={{ username }}&draw={{ draw_date|urlencode }}">📈 ยอดขายสด</a>
            <a href="/risk-control?user={{ username }}&draw={{ draw_date|urlencode }}">🛡️ ควบคุมความเสี่ยง</a>
            <a href="/credits?user={{ username }}&draw={{ draw_date|urlencode }}">💳 เครดิต</a>
            <a href="/accounts?user={{ username }}&draw={{ draw_date|urlencode }}">📒 บัญชี/รับชำระ</a>
            <a href="/dealer?user={{ username }}&draw={{ draw_date|urlencode }}">🎯 เจ้ามือรายย่อย</a>
            <a href="/mail-settings?user={{ username }}&draw={{ draw_date|urlencode }}">✉️ ตั้งค่าอีเมล</a>
            {% if role in ['Admin', 'Master Agent', 'Agent'] %}<a href="/integrations?user={{ username }}&draw={{ draw_date|urlencode }}">🔗 เชื่อมต่อแชท</a>{% endif %}
            {% if role == 'Admin' %}
            <a href="/audit-all?user={{ username }}&draw={{ draw_date|urlencode }}">🔍 ตรวจสอบทั้งหมด</a>
            <a href="/results?user={{ username }}&draw={{ draw_date|urlencode }}">🏆 ออกผลรางวัล</a>
            <a href="/db-inspector?user={{ username }}&draw={{ draw_date|urlencode }}">🗄️ ตรวจสอบ DB</a>
            <a href="/backup?user={{ username }}&draw={{ draw_date|urlencode }}">💾 สำรอง/นำเข้าข้อมูล</a>
            {% endif %}
            <a href="/password?user={{ username }}&draw={{ draw_date|urlencode }}">⚙ ตั้งค่าเริ่มต้น</a>
            <a href="/customers?user={{ username }}&draw={{ draw_date|urlencode }}">👥 จัดการลูกค้า</a>
        </div>
        <div class="d-flex align-items-center gap-3">
            <span id="live-clock" class="text-info fw-bold font-monospace">กำลังโหลด...</span>
            <a href="/logout" class="btn btn-danger btn-sm fw-bold px-3">🚪 ออกจากระบบ</a>
        </div>
    </div>

    <div class="ticker-banner">
        <span>📢 งวดที่กำลังทำงาน: {{ draw_date }}</span>
        {% if current_close_time %}
        <span id="countdown-timer" class="countdown-badge">กำลังโหลดเวลา...</span>
        <script>startCountdown("{{ current_close_time }}");</script>
        {% endif %}
    </div>

    <div class="main-wrapper">
        <div class="sidebar">
            <div class="user-profile-box">
                <div class="text-warning fw-bold fs-5">👤 ยินดีต้อนรับ</div>
                <div class="text-white fw-bold fs-6 mt-1">{{ username }}</div>
                <div class="text-info small">({{ role }})</div>
            </div>

            <div class="sidebar-section-title">จัดการผู้ใช้</div>
            {% if role == 'Admin' %}
                <a href="/users?user={{ username }}&draw={{ draw_date|urlencode }}" class="sidebar-menu-item">▶ Master</a>
                <a href="/users?user={{ username }}&draw={{ draw_date|urlencode }}" class="sidebar-menu-item">▶ เอเย่นต์</a>
                <a href="/users?user={{ username }}&draw={{ draw_date|urlencode }}" class="sidebar-menu-item">▶ สมาชิก</a>
            {% elif role == 'Master Agent' %}
                <a href="/users?user={{ username }}&draw={{ draw_date|urlencode }}" class="sidebar-menu-item">▶ เอเย่นต์</a>
                <a href="/users?user={{ username }}&draw={{ draw_date|urlencode }}" class="sidebar-menu-item">▶ สมาชิก</a>
            {% elif role == 'Agent' %}
                <a href="/users?user={{ username }}&draw={{ draw_date|urlencode }}" class="sidebar-menu-item">▶ สมาชิก</a>
            {% endif %}

            <div class="sidebar-section-title">ตั้งค่าเรตพิเศษ</div>
            <a href="/customer-rates-page?user={{ username }}" class="sidebar-menu-item text-warning fw-bold">
                ⚙️ เรตลูกค้าแยกตามหวย
            </a>

{% if role == 'Admin' %}
            <a href="/system-reset?user={{ username }}" class="btn btn-outline-danger btn-sm fw-bold mt-2">
                ⚠️ รีเซ็ตระบบ (Go-Live)
            </a>
            {% endif %}

            <div class="sidebar-section-title">แทงหวย</div>
            <a href="/campaigns?user={{ username }}" class="sidebar-menu-item text-warning fw-bold">▶ จัดการและเลือกงวดหวย</a>
            {% if role == 'Admin' %}
            <a href="/blocked-numbers?user={{ username }}&draw={{ draw_date|urlencode }}" class="sidebar-menu-item">🚫 จัดการเลขอั้น</a>
            {% endif %}

            <div class="sidebar-section-title">รายงานและเครื่องมือ</div>
            <a href="/results?user={{ username }}&draw={{ draw_date|urlencode }}" class="sidebar-menu-item">▶ ชนะ แพ้ (รายละเอียด)</a>
            <a href="/reports?user={{ username }}&draw={{ draw_date|urlencode }}" class="sidebar-menu-item">▶ รายงานยอดขาย</a>
            <a href="/audit-discount?user={{ username }}&draw={{ draw_date|urlencode }}" class="sidebar-menu-item">🔍 ตรวจสอบส่วนลดลูกค้า</a>
        </div>

        <div class="content-area">
            {% if msg %}
                <div class="alert alert-success text-center fw-bold">{{ msg }}</div>
            {% endif %}
            {% if error %}
                <div class="alert alert-danger text-center fw-bold" style="font-size: 1.1rem; border: 2px solid #dc3545;">⚠️ {{ error }}</div>
            {% endif %}
            {{ content | safe }}
        </div>
    </div>
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
"""

LOGIN_TEMPLATE = """
<!DOCTYPE html>
<html lang="th">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login - Lotto ERP Cloud</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
</head>
<body class="bg-dark d-flex align-items-center justify-content-center" style="height: 100vh;">
    <div class="card bg-white p-4 shadow border border-warning" style="width: 380px;">
        <h3 class="text-center text-primary mb-4 fw-bold">☁ Lotto ERP Cloud</h3>
        {% if error %}
            <div class="alert alert-danger py-2 text-center">{{ error }}</div>
        {% endif %}
        <form method="POST" action="/login">
            <div class="mb-3">
                <label class="form-label fw-bold text-dark">ชื่อผู้ใช้งาน (Username)</label>
                <input type="text" name="username" class="form-control" required autofocus>
            </div>
            <div class="mb-3">
                <label class="form-label fw-bold text-dark">รหัสผ่าน (Password)</label>
                <input type="password" name="password" class="form-control" required>
            </div>
            <button type="submit" class="btn btn-warning w-100 fw-bold py-2 text-dark">เข้าสู่ระบบ</button>
        </form>
    </div>
</body>
</html>
"""

# ================= 8. หน้าจอและฟังก์ชันรีเซ็ตระบบ (Factory Reset สำหรับ Admin) =================
SYSTEM_RESET_TEMPLATE = """
<!DOCTYPE html>
<html lang="th">
<head>
    <meta charset="UTF-8">
    <title>LuckyNumber - System Reset (Go-Live)</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
</head>
<body class="bg-danger-subtle d-flex align-items-center justify-content-center" style="height: 100vh;">
    <div class="card shadow-lg p-5 border border-danger border-3 bg-white" style="max-width: 600px; width: 100%;">
        <div class="text-center mb-4">
            <i class="fa-solid fa-triangle-exclamation text-danger fa-4x mb-3"></i>
            <h2 class="text-danger fw-bold">⚠️ พื้นที่อันตราย: รีเซ็ตระบบเพื่อใช้งานจริง (Factory Reset)</h2>
            <p class="text-muted small mt-2">คำสั่งนี้จะล้างข้อมูลการทดสอบทั้งหมดในฐานข้อมูลออกอย่างถาวร (โพย, ลูกค้า, สมาชิกทดสอบ, เลขอั้น, เรต, และงวดหวย) เพื่อให้ระบบสะอาดพร้อมเริ่มต้นใช้งานจริง</p>
        </div>

        {% if error %}
        <div class="alert alert-danger text-center fw-bold">{{ error }}</div>
        {% endif %}

        <form method="POST" action="/execute-system-reset" onsubmit="return confirm('⚠️ คำเตือนขั้นเด็ดขาด! คุณแน่ใจจริงๆ หรือไม่ที่จะล้างข้อมูลทั้งหมดในระบบออก? ข้อมูลที่ถูกลบจะไม่สามารถกู้คืนได้!');">
            <input type="hidden" name="username" value="{{ username }}">
            
            <div class="mb-3">
                <label class="form-label fw-bold text-dark">🔑 ยืนยันรหัสผ่าน Admin ของคุณ:</label>
                <input type="password" name="admin_password" class="form-control form-control-lg" placeholder="กรอกรหัสผ่านเพื่อยืนยัน..." required autofocus>
            </div>

            <div class="d-grid gap-2 mt-4">
                <button type="submit" class="btn btn-danger btn-lg fw-bold py-3">
                    <i class="fa-solid fa-bomb"></i> ยืนยันล้างข้อมูลและรีเซ็ตระบบทั้งหมด
                </button>
                <a href="/campaigns?user={{ username }}" class="btn btn-outline-secondary btn-lg fw-bold py-2">
                    ❌ ยกเลิกและกลับสู่หน้าหลัก
                </a>
            </div>
        </form>
    </div>
</body>
</html>
"""

@app.get("/system-reset", response_class=HTMLResponse)
def system_reset_page(user: str, error: str = None):
    try:
        conn = connect_db()
        c = conn.cursor()
        # ตรวจสอบสิทธิ์ว่าเป็น Admin จริงหรือไม่
        c.execute("SELECT role FROM Users WHERE username=%s", (user,))
        res = c.fetchone()
        conn.close()
        
        role = res[0] if res else ""
        if role != 'Admin':
            return RedirectResponse(url=f"/campaigns?user={_q(user)}", status_code=303)
    except:
        return RedirectResponse(url=f"/campaigns?user={_q(user)}", status_code=303)

    return Template(SYSTEM_RESET_TEMPLATE).render(username=user, error=error)

@app.post("/execute-system-reset")
def execute_system_reset(username: str = Form(...), admin_password: str = Form(...)):
    try:
        conn = connect_db()
        c = conn.cursor()

        # 1. ตรวจสอบรหัสผ่านของ Admin (username มาจาก session เท่านั้น)
        c.execute("SELECT password FROM Users WHERE username=%s AND role='Admin'", (username,))
        row = c.fetchone()
        if not row or not common.verify_password(row[0], admin_password):
            conn.close()
            return RedirectResponse(url="/system-reset?" + urlencode({"user": username, "error": "รหัสผ่าน Admin ไม่ถูกต้อง ไม่สามารถรีเซ็ตระบบได้!"}), status_code=303)

        # 2. เคลียร์ข้อมูลทั้งหมด (ลำดับสำคัญ: ตารางที่อ้างอิง Customers ลบก่อน)
        for tbl in ("Transactions", "TempDraft", "BlockedNumbers", "CustomerLottoRates", "AgentSettlements",
                    "DrawResults", "Customers", "LotteryCampaigns"):
            c.execute(f"DELETE FROM {tbl};")

        # 3. ลบ Users ทั้งหมด ยกเว้นบัญชี Admin ที่กำลังใช้งาน
        c.execute("DELETE FROM Users WHERE username != %s;", (username,))
        conn.commit()
        conn.close()
        return RedirectResponse(url="/login?" + urlencode({"error": "รีเซ็ตระบบสำเร็จ! ข้อมูลถูกล้างเรียบร้อยพร้อมเริ่มใช้งานจริงแล้ว"}), status_code=303)
    except Exception as e:
        print("system reset error:", e)
        return RedirectResponse(url="/system-reset?" + urlencode({"user": username, "error": "เกิดข้อผิดพลาดในการรีเซ็ต ข้อมูลไม่ถูกเปลี่ยนแปลง"}), status_code=303)

CAMPAIGN_TEMPLATE = """
<div class="container-fluid my-3 px-3">
    {% if missing_close_time_campaigns %}
    <div class="alert alert-danger border border-danger shadow p-3 mb-4 rounded">
        <h5 class="fw-bold text-danger"><i class="fa-solid fa-triangle-exclamation"></i> แจ้งเตือนสำคัญ: พบงวดหวยที่ยังไม่ได้กำหนด "เวลาปิดรับ" จำนวน {{ missing_close_time_campaigns | length }} งวด</h5>
        <ul class="mb-0 fw-bold text-danger">
            {% for mc in missing_close_time_campaigns %}
                <li>งวด: {{ mc['draw_date'] }} (ID: {{ mc['id'] }}) — <a href="/campaigns?user={{ username }}&edit_id={{ mc['id'] }}" class="btn btn-sm btn-outline-danger py-0 fw-bold">แก้ไขด่วนที่นี่</a></li>
            {% endfor %}
        </ul>
    </div>
    {% endif %}

    <div class="card bg-white p-4 shadow border mb-4">
        <h2 class="text-center text-primary mb-4 fw-bold">📌 จัดการและเลือกงวดหวย</h2>
        
        {% if role == 'Admin' %}
            {% if edit_campaign %}
            <div class="card bg-warning-subtle p-3 mb-4 border border-warning">
                <h5 class="text-dark mb-3 fw-bold">✏️ แก้ไขงวดหวยและเวลาปิดรับ</h5>
                <form method="POST" action="/update-campaign">
                    <input type="hidden" name="user" value="{{ username }}">
                    <input type="hidden" name="campaign_id" value="{{ edit_campaign[3] }}">
                    <div class="mb-2">
                        <label class="form-label fw-bold text-dark">ชื่อหวย:</label>
                        <input type="text" name="lotto_name" class="form-control" value="{{ edit_campaign[0] }}" required>
                    </div>
                    <div class="mb-2">
                        <label class="form-label fw-bold text-dark">งวดวันที่:</label>
                        <input type="text" name="draw_date" class="form-control" value="{{ edit_campaign[1] }}" required>
                    </div>
                    <div class="row mb-3">
                        <div class="col-md-6"><label class="form-label fw-bold text-success">🟢 เวลาเปิดรับแทง:</label>
                        <input type="datetime-local" name="open_time" class="form-control" value="{{ edit_campaign[5] or '' }}" required></div>
                        <div class="col-md-6"><label class="form-label fw-bold text-danger">⏰ เวลาปิดรับแทง:</label>
                        <input type="datetime-local" name="close_time" class="form-control" value="{{ edit_campaign[4] or '' }}" required></div>
                        <div class="form-text">ระบบเปิด-ปิดรับให้อัตโนมัติตามเวลาที่กำหนด (ก่อนเวลาเปิด/หลังเวลาปิดจะบันทึกโพยไม่ได้)</div>
                    </div>
                    <div class="d-flex gap-2">
                        <button type="submit" class="btn btn-warning w-100 fw-bold py-2">💾 บันทึกการแก้ไข</button>
                        <a href="/campaigns?user={{ username }}" class="btn btn-outline-dark w-100 fw-bold py-2">ยกเลิก</a>
                    </div>
                </form>
            </div>
            {% else %}
            <div class="card bg-light p-3 mb-4 border border-primary">
                <h5 class="text-primary mb-3 fw-bold">➕ เปิดงวดหวยใหม่ (Admin)</h5>
                <form method="POST" action="/create-campaign">
                    <input type="hidden" name="user" value="{{ username }}">
                    <div class="mb-2">
                        <label class="form-label fw-bold text-dark">ชื่อหวย:</label>
                        <input type="text" name="lotto_name" class="form-control" placeholder="เช่น หวยรัฐบาล, หวยลาว" required>
                    </div>
                    <div class="mb-2">
                        <label class="form-label fw-bold text-dark">งวดวันที่:</label>
                        <input type="text" name="draw_date" class="form-control" placeholder="เช่น 16 ตุลาคม 2026" required>
                    </div>
                    <div class="row mb-3">
                        <div class="col-md-6"><label class="form-label fw-bold text-success">🟢 เวลาเปิดรับแทง:</label>
                        <input type="datetime-local" name="open_time" class="form-control" value="{{ now_local }}" required></div>
                        <div class="col-md-6"><label class="form-label fw-bold text-danger">⏰ เวลาปิดรับแทง:</label>
                        <input type="datetime-local" name="close_time" class="form-control" required></div>
                        <div class="form-text">ระบบเปิด-ปิดรับให้อัตโนมัติตามเวลาที่กำหนด</div>
                    </div>
                    <button type="submit" class="btn btn-primary w-100 fw-bold py-2">เปิดงวดใหม่ (กำหนดเวลาเปิด-ปิดรับ)</button>
                </form>
            </div>
            {% endif %}
        {% endif %}
        
        {{ cards_html|safe }}
    </div>
</div>
"""

BLOCKED_TEMPLATE = """
<div class="row">
    <div class="col-md-5 mb-4">
        <div class="card shadow p-4">
            {% if edit_blocked %}
                <h4 class="text-warning mb-3 fw-bold">✏️ แก้ไขเลขอั้น</h4>
                <form method="POST" action="/update-blocked">
                    <input type="hidden" name="user" value="{{ username }}">
                    <input type="hidden" name="draw" value="{{ draw_date }}">
                    <input type="hidden" name="blocked_id" value="{{ edit_blocked[0] }}">
                    <div class="mb-3"><label class="form-label fw-bold">หมายเลขเลขอั้น:</label><input type="text" name="raw_num" class="form-control" value="{{ edit_blocked[2] }}" required></div>
                    <div class="mb-3"><label class="form-label fw-bold">สถานะ:</label><select name="status" class="form-select"><option value="ปิดรับ" {% if edit_blocked[3] == 'ปิดรับ' %}selected{% endif %}>ปิดรับ</option><option value="จ่ายครึ่ง" {% if edit_blocked[3] == 'จ่ายครึ่ง' %}selected{% endif %}>จ่ายครึ่ง</option></select></div>
                    <button type="submit" class="btn btn-warning w-100 fw-bold mb-2">💾 บันทึก</button>
                    <a href="/blocked-numbers?user={{ username }}&draw={{ draw_date|urlencode }}" class="btn btn-outline-secondary w-100 fw-bold">ยกเลิก</a>
                </form>
            {% else %}
                <h4 class="text-danger mb-3 fw-bold">🚫 นำเข้าเลขอั้น</h4>
                <form method="POST" action="/save-blocked">
                    <input type="hidden" name="user" value="{{ username }}">
                    <input type="hidden" name="draw" value="{{ draw_date }}">
                    <div class="mb-3"><label class="form-label fw-bold">ข้อมูลดิบ (ใช้คอมม่าคั่น):</label><textarea name="raw_input" class="form-control" rows="5" required autofocus></textarea></div>
                    <div class="mb-3"><label class="form-label fw-bold">สถานะ:</label><select name="status" class="form-select"><option value="ปิดรับ">ปิดรับ</option><option value="จ่ายครึ่ง">จ่ายครึ่ง</option></select></div>
                    <button type="submit" class="btn btn-danger w-100 fw-bold py-2">💾 ประมวลผลเลขอั้น</button>
                </form>
            {% endif %}
        </div>
    </div>
    <div class="col-md-7">
        <div class="card shadow p-4">
            <div class="d-flex justify-content-between align-items-center mb-3">
                <h4 class="text-primary mb-0 fw-bold">📋 รายการเลขอั้นงวดนี้</h4>
                {% if blocked_list %}
                <a href="/clear-blocked?user={{ username }}&draw={{ draw_date|urlencode }}" class="btn btn-outline-danger btn-sm fw-bold" onclick="return confirm('⚠️ ล้างข้อมูลทั้งหมด?')">🗑️ ล้างข้อมูลเลขอั้น</a>
                {% endif %}
            </div>
            <div class="table-responsive" style="max-height: 500px; overflow-y: auto;">
                <table class="table table-striped table-bordered text-center align-middle" style="font-size: 0.9rem;">
                    <thead class="table-dark sticky-top">
                        <tr><th>ID</th><th>หมายเลข</th><th>สถานะ</th><th>ประเภท</th><th>จัดการ</th></tr>
                    </thead>
                    <tbody>
                        {% for b in blocked_list %}
                        <tr>
                            <td>{{ b[0] }}</td><td><b class="text-danger fs-6">{{ b[2] }}</b></td><td><span class="badge {% if b[3] == 'ปิดรับ' %}bg-danger{% else %}bg-warning text-dark{% endif %}">{{ b[3] }}</span></td><td>{{ b[4] }}</td>
                            <td><a href="/blocked-numbers?user={{ username }}&draw={{ draw_date|urlencode }}&edit_id={{ b[0] }}" class="btn btn-warning btn-sm py-0 px-1 fw-bold">✏️</a> <a href="/delete-blocked?id={{ b[0] }}&user={{ username }}&draw={{ draw_date|urlencode }}" class="btn btn-outline-danger btn-sm py-0 px-1 fw-bold">🗑️</a></td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>
"""

BUY_CONTENT = r"""<style>
 .quick-btn{background:#0d6efd;color:#fff;font-weight:bold;border:none;padding:8px 15px;border-radius:6px;flex-grow:1;font-size:.9rem}
 .preview-box{background:#ccfeff;border:2px solid #0dcaf0;padding:10px;border-radius:6px;font-family:monospace;font-weight:bold;margin-bottom:12px;min-height:45px;display:flex;align-items:center;flex-wrap:wrap;gap:5px}
 .bill-card{background:#fff;border:2px solid #222;border-radius:8px;padding:12px;font-size:.78rem;height:100%}
 .bill-head{background:#111;color:#f3e5ab;text-align:center;font-weight:bold;font-size:1.1rem;padding:4px;border-radius:4px}
 .bill-row{display:flex;justify-content:space-between;gap:8px;margin:2px 0}
 .bill-t{width:100%;margin-top:6px;border-collapse:collapse}.bill-t th{background:#eee;border:1px solid #bbb;text-align:center;padding:2px}
 .bill-t td{border:1px solid #ddd;text-align:center;padding:2px}.bill-net td{background:#d1e7dd;font-weight:bold;font-size:.95rem}
</style>
<div class="row">
    <div class="col-lg-8">
        <div class="mb-2 text-end"><a class="btn btn-outline-danger btn-sm fw-bold" href="/cancel-bills?user={{ username }}&draw={{ draw_date|urlencode }}">🗑️ ยกเลิกบิล</a> <a class="btn btn-outline-secondary btn-sm" href="/action-log?user={{ username }}&draw={{ draw_date|urlencode }}">📋 รายงานการกระทำ</a></div>
        <div class="card shadow p-4 mb-3">
            {{ book_banner|safe }}
            <form id="custForm" method="GET" action="/buy">
                <input type="hidden" name="user" value="{{ username }}">
                <input type="hidden" name="draw" value="{{ draw_date }}">
                <div class="mb-3">
                    <label class="form-label fw-bold text-dark">เลือกลูกค้า / สายงาน:</label>
                    <select name="selected" id="customerSelect" class="form-select form-select-lg" onchange="document.getElementById('custForm').submit()">
                        {% for c in customers %}
                            <option value="{{ c[0] }}|{{ c[1] }}|{{ c[2] }}" {% if selected_target_raw and selected_target_raw == c[0]|string ~ '|' ~ c[1] ~ '|' ~ c[2] %}selected{% endif %}>{{ c[1] }} ({{ 'ลูกค้า' if c[2] == 'Customer' else 'สายงาน' }})</option>
                        {% endfor %}
                    </select>
                </div>
            </form>

            <div class="fw-bold text-dark small mb-1">ฟังก์ชั่นเสริม:</div>
            <div class="d-flex gap-2 mb-2 flex-wrap">
                <button type="button" class="quick-btn" onclick="apply6Box()">6กลับ</button>
                <button type="button" class="quick-btn" onclick="apply19Door()">รูด19ประตู</button>
                <button type="button" class="quick-btn" onclick="applyFrontRoot()">รูดหน้า</button>
                <button type="button" class="quick-btn" onclick="applyBackRoot()">รูดหลัง</button>
            </div>
            <div class="preview-box" id="previewContent"><span class="text-muted small">preview:- (พิมพ์เลข 1 ตัวแล้วกดรูด หรือเลข 2-3 ตัวแล้วกด 6กลับ/สลับเลข)</span></div>

            <form method="POST" action="/add-draft" onreset="resetPreview()">
                <input type="hidden" name="user" value="{{ username }}">
                <input type="hidden" name="draw" value="{{ draw_date }}">
                <input type="hidden" name="customer_info" value="{{ selected_target_raw }}">
                <div class="mb-2">
                    <label class="form-label fw-bold text-dark mb-1">เลข &nbsp;=&nbsp; บน/3ตัวตรง &nbsp;&times;&nbsp; ล่าง/3ตัวโต๊ด</label>
                    <div class="row g-2 align-items-center mb-2">
                        <div class="col-md-3"><input type="text" id="mainNumInput" name="col_num" class="form-control" placeholder="พิมพ์เลข... (คั่นหลายเลขด้วย ,)" oninput="refreshPreview()" autocomplete="off"></div>
                        <div class="col-auto fw-bold fs-5 text-dark">=</div>
                        <div class="col-md-4"><input type="number" step="any" min="0" id="topAmtInput" name="col_teng" class="form-control" placeholder="ยอดเงิน (บน)" oninput="refreshPreview()"></div>
                        <div class="col-auto fw-bold fs-5 text-dark">&times;</div>
                        <div class="col-md-4"><input type="number" step="any" min="0" id="botAmtInput" name="col_tod" class="form-control" placeholder="ยอดเงิน (ล่าง)" oninput="refreshPreview()"></div>
                    </div>
                </div>
                <div class="mb-3">
                    <label class="form-label fw-bold text-dark small">คีย์ต่อเนื่อง ใช้ "," คั่น (รวดเร็วไม่หน่วง)</label>
                    <input type="text" name="raw_input" class="form-control" placeholder="พิมพ์เลขและราคา...">
                </div>
                <div class="d-flex gap-2">
                    <button type="reset" class="btn btn-danger fw-bold px-4">ยกเลิก</button>
                    <button type="submit" class="btn btn-success fw-bold flex-grow-1">➕ บันทึกลงรายการร่าง</button>
                </div>
            </form>
        </div>

        <form method="POST" action="/quick-add" class="card shadow p-3 mb-3 border-warning">
            <input type="hidden" name="user" value="{{ username }}">
            <input type="hidden" name="draw" value="{{ draw_date }}">
            <input type="hidden" name="customer_info" value="{{ selected_target_raw }}">

<div class="mb-2 p-2 border rounded bg-light small" id="impBox">
  <b>📥 นำเข้าจากไฟล์:</b>
  <input type="file" id="impFile" accept=".xlsx,.xlsm,.pdf,.txt,.csv,.png,.jpg,.jpeg" class="form-control form-control-sm d-inline-block" style="max-width:260px">
  <button type="button" class="btn btn-sm btn-outline-primary" onclick="impGo()">อ่านไฟล์ → ใส่ช่องคีย์ด่วน</button>
  <span id="impMsg" class="ms-1"></span>
</div>
<script>
async function impGo(){
  const f=document.getElementById('impFile').files[0], m=document.getElementById('impMsg');
  if(!f){m.textContent='เลือกไฟล์ก่อน';return;}
  m.textContent='กำลังอ่าน...';
  const fd=new FormData(); fd.append('file',f);
  try{
    const r=await fetch('/import-extract',{method:'POST',body:fd,credentials:'same-origin'}); const j=await r.json();
    const t=document.getElementById('quickText'); if(j.text){t.value=(t.value?t.value.trim()+'\n':'')+j.text; t.dispatchEvent(new Event('input'));}
    m.textContent=(j.text?('อ่านได้ '+j.text.split('\n').length+' บรรทัด — ตรวจแล้วกดบันทึก. '):'')+(j.notes||[]).join(' | ');
  }catch(e){m.textContent='อ่านไฟล์ไม่สำเร็จ';}
}
</script>

            <label class="form-label small fw-bold mb-1">⚡ คีย์ด่วน / วางโพย <span class="text-muted fw-normal">— เลข=บน*ล่าง คั่นด้วย , หรือขึ้นบรรทัดใหม่ · เลขยอดเท่ากัน: 14,41=10*10 · ไม่ซื้อฝั่งใดใส่ 0 เช่น 456=0*50</span></label>
            <textarea id="quickText" name="quick_text" class="form-control" rows="3" style="resize:vertical;overflow:hidden;min-height:78px;font-family:monospace"
              placeholder="14=10*10,41=10*10,45=10*20,123=100*50&#10;หรือ&#10;14,41=10*10&#10;123=100*50&#10;456=0*50" oninput="autoGrow(this)" required></textarea>
            <div id="quickPreview" class="small text-muted mt-1"></div>
            <button class="btn btn-warning fw-bold mt-2 px-4">⚡ เพิ่มเข้าโพยร่าง</button>
        </form>

        {% macro billcard(with_disc) %}
        <div class="bill-card">
          <div class="bill-head">{{ lotto_name_for_bill }}</div>
          <div class="text-center small mb-1">งวด {{ draw_date_clean }}</div>
          <div class="bill-row"><span>{{ preview_time }}</span><span>เลขที่บิล {{ preview_bill_no }}</span></div>
          <div class="bill-row"><span>ลูกค้า: <b>{{ customer_name_for_bill }}</b></span><span>ผู้ขาย: <b>{{ username }}</b></span></div>
          <table class="bill-t">
            <thead><tr><th>ตัวเลข</th><th>บน/3ตรง</th><th>Rate</th><th>ล่าง/โต๊ด</th><th>Rate</th><th>รวม</th>{% if with_disc %}<th>ส่วนลด</th>{% endif %}</tr></thead>
            <tbody>
            {% for r in draft_rows %}
              <tr><td><b>{{ r.num }}</b></td>
              <td>{{ '{:,.2f}'.format(r.top) if r.top else '-' }}</td><td>{% if r.top and r.top_rate is not none %}({{ '{:g}'.format(r.top_rate) }}){% endif %}</td>
              <td>{{ '{:,.2f}'.format(r.bot) if r.bot else '-' }}</td><td>{% if r.bot and r.bot_rate is not none %}({{ '{:g}'.format(r.bot_rate) }}){% endif %}</td>
              <td><b>{{ '{:,.2f}'.format(r.total) }}</b></td>{% if with_disc %}<td class="text-danger">{{ '{:,.2f}'.format(r.disc) }}</td>{% endif %}</tr>
            {% endfor %}
            </tbody>
            <tfoot>
              <tr><td colspan="5" class="text-end fw-bold">ยอดรวม</td><td class="fw-bold">{{ '{:,.2f}'.format(dtot.amt) }}</td>{% if with_disc %}<td class="text-danger fw-bold">{{ '{:,.2f}'.format(dtot.disc) }}</td>{% endif %}</tr>
              {% if with_disc %}<tr class="bill-net"><td colspan="5" class="text-end">ยอดสุทธิหลังหักส่วนลด</td><td colspan="2">{{ '{:,.2f}'.format(dtot.net) }}</td></tr>{% endif %}
            </tfoot>
          </table>
          <div class="text-center small text-muted mt-2">{{ 'บิลสำหรับผู้ขาย (มีส่วนลด)' if with_disc else 'บิลสำหรับลูกค้า' }}</div>
        </div>
        {% endmacro %}

        <div class="card shadow p-4 mb-4">
            <h4 class="text-primary mb-3 fw-bold text-center">📋 โพยร่าง (รอออกบิล)</h4>
            <div class="table-responsive">
                <table class="table table-sm table-bordered text-center align-middle" style="font-size:.9rem">
                    <thead class="table-dark"><tr><th>ตัวเลข</th><th>บน/3ตัวตรง</th><th>Rate</th><th>ล่าง/3ตัวโต๊ด</th><th>Rate</th><th>รวม</th><th></th></tr></thead>
                    <tbody>
                    {% for r in draft_rows %}
                      <tr>
                        <td><b class="fs-6">{{ r.num }}</b>{% if r.status != 'ปกติ' %} <span class="badge bg-warning text-dark">{{ r.status }}</span>{% endif %}</td>
                        <td>{{ '{:,.2f}'.format(r.top) if r.top else '-' }}</td>
                        <td class="text-muted">{% if r.top and r.top_rate is not none %}({{ '{:g}'.format(r.top_rate) }}){% endif %}</td>
                        <td>{{ '{:,.2f}'.format(r.bot) if r.bot else '-' }}</td>
                        <td class="text-muted">{% if r.bot and r.bot_rate is not none %}({{ '{:g}'.format(r.bot_rate) }}){% endif %}</td>
                        <td class="fw-bold text-success">{{ '{:,.2f}'.format(r.total) }}</td>
                        <td><form method="POST" action="/delete-draft-group" class="m-0">
                          <input type="hidden" name="user" value="{{ username }}"><input type="hidden" name="draw" value="{{ draw_date }}">
                          <input type="hidden" name="customer_info" value="{{ selected_target_raw }}"><input type="hidden" name="item_ids" value="{{ r.ids_csv }}">
                          <button class="btn btn-link btn-sm text-danger p-0 fw-bold">ลบ</button></form></td>
                      </tr>
                    {% else %}
                      <tr><td colspan="7" class="text-muted py-3">ยังไม่มีรายการโพยร่าง</td></tr>
                    {% endfor %}
                    </tbody>
                    {% if draft_rows %}
                    <tfoot class="table-light fw-bold"><tr>
                      <td class="text-end">รวม</td><td>{{ '{:,.2f}'.format(dtot.top) }}</td><td></td><td>{{ '{:,.2f}'.format(dtot.bot) }}</td><td></td>
                      <td class="text-success fs-6">{{ '{:,.2f}'.format(dtot.amt) }}</td><td></td>
                    </tr></tfoot>
                    {% endif %}
                </table>
            </div>
            {% if credit %}<div class="alert {{ 'alert-warning' if credit.balance < dtot.net else 'alert-info' }} py-1 small mb-2">💳 เครดิต{{ credit.who }} ({{ credit.name }}) คงเหลือ <b>{{ '{:,.2f}'.format(credit.balance) }}</b> บาท{% if credit.balance < dtot.net %} — <b>ไม่พอสำหรับยอดสุทธิ {{ '{:,.2f}'.format(dtot.net) }}</b>{% endif %}</div>{% endif %}
            <div class="d-flex gap-2 mt-2">
                <button type="button" class="btn btn-primary flex-grow-1 fw-bold" data-bs-toggle="modal" data-bs-target="#billModal" {% if not draft_rows %}disabled{% endif %}>💾 บันทึก/ออกบิล</button>
                <a href="/clear-draft?user={{ username }}&draw={{ draw_date|urlencode }}&selected={{ selected_target_raw|urlencode }}" class="btn btn-danger fw-bold px-4 {% if not draft_rows %}disabled{% endif %}" onclick="return confirm('ยืนยันล้างโพยทั้งหมด?')">🗑️ ล้างโพย</a>
            </div>
        </div>
    </div>

    <div class="col-lg-4">
        <div class="card shadow p-3 bg-white mb-4 border">
            <label class="fw-bold text-dark mb-1">เลขอั้นปิดรับ:</label><textarea class="form-control mb-3 bg-light text-danger fw-bold" rows="3" readonly>{{ block_closed }}</textarea>
            <label class="fw-bold text-dark mb-1">เลขอั้น 3ตัวตรง-โต๊ด ทุกกลับ(จ่ายครึ่ง):</label><textarea class="form-control mb-3 bg-light text-dark" rows="3" readonly>{{ block_3d }}</textarea>
            <label class="fw-bold text-dark mb-1">เลขอั้น 2ตัว บน-ล่างและตัวกลับ(จ่ายครึ่ง):</label><textarea class="form-control bg-light text-dark" rows="3" readonly>{{ block_2d }}</textarea>
        </div>

        <div class="card shadow p-3 bg-white mb-4 border">
            <h5 class="text-center fw-bold mb-3">รายการล่าสุด</h5>
            <div class="table-responsive" style="max-height: 400px; overflow-y: auto;">
                <table class="table table-sm table-bordered text-center align-middle" style="font-size: 0.8rem;">
                    <thead class="table-dark">
                        <tr><th>TIME</th><th>บิล</th><th>เลข</th><th>ยอดซื้อ</th></tr>
                    </thead>
                    <tbody>
                        {% for tx in recent_transactions %}
                        <tr>
                            <td><small>{{ tx[2][-8:] }}</small></td>
                            <td><code>{{ tx[7] }}</code></td>
                            <td><b>{{ tx[8] }}</b></td>
                            <td>{{ "{:,.0f}".format(tx[10] | float) }}</td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>

<div class="modal fade" id="billModal" tabindex="-1" aria-hidden="true" data-bs-backdrop="static">
  <div class="modal-dialog modal-xl modal-dialog-scrollable"><div class="modal-content">
    <div class="modal-header py-2"><h5 class="modal-title fw-bold">🧾 ตรวจสอบบิลก่อนบันทึก</h5>
      <button type="button" class="btn-close" data-bs-dismiss="modal"></button></div>
    <div class="modal-body" style="background:#f1f1f1">
      <div class="row g-3">
        <div class="col-lg-6">{{ billcard(false) }}</div>
        <div class="col-lg-6">{{ billcard(true) }}</div>
      </div>
      <div class="small text-muted mt-2">เลขที่บิลและเวลาเป็นค่าตัวอย่าง ระบบจะออกเลขจริงเมื่อกดบันทึก · บิลใบที่ 1 (ไม่มีส่วนลด) จะถูกส่งเป็นรูปภาพให้ลูกค้าทางแชทที่ผูกไว้</div>
      {% if credit and credit.balance < dtot.net %}<div class="alert alert-danger mt-2 mb-0 fw-bold">❌ เครดิตไม่พอ ไม่สามารถบันทึกบิลได้ (คงเหลือ {{ '{:,.2f}'.format(credit.balance) }} / ต้องใช้ {{ '{:,.2f}'.format(dtot.net) }})</div>{% endif %}
    </div>
    <div class="modal-footer justify-content-center gap-2">
      <form method="POST" action="/confirm-bill" class="m-0" onsubmit="this.querySelector('button').disabled=true;">
        <input type="hidden" name="user" value="{{ username }}">
        <input type="hidden" name="draw" value="{{ draw_date }}">
        <input type="hidden" name="customer_info" value="{{ selected_target_raw }}">
        <input type="hidden" name="lotto_name" value="{{ lotto_name_for_bill }}">
        <button class="btn btn-success fw-bold px-5" {% if credit and credit.balance < dtot.net %}disabled{% endif %}>✅ บันทึกบิล/ส่งบิล</button>
      </form>
      <button type="button" class="btn btn-outline-danger fw-bold px-5" data-bs-dismiss="modal">✖ ยกเลิกบิล</button>
    </div>
  </div></div>
</div>
<script>
var baseNum='';
function val(id){return document.getElementById(id).value;}
function autoGrow(el){ el.style.height='auto'; el.style.height=Math.max(78,el.scrollHeight+2)+'px'; quickPreview(el.value); }
function quickPreview(t){
  var box=document.getElementById('quickPreview'); if(!box) return;
  var s=t.replace(/＝/g,'=').replace(/\s*=\s*/g,'=').replace(/\s*\*\s*/g,'*').replace(/(\d)\s*[xX×]\s*(\d)/g,'$1*$2');
  var toks=s.split(/[,\s;]+/).filter(Boolean), pend=[], n=0, tot=0, bad=0;
  toks.forEach(function(k){
    if(k.indexOf('=')<0){pend.push(k);return;}
    var p=k.split('='), l=p[0], r=p[1]||''; if(l) pend.push(l);
    var m=r.match(/^(\d+(?:\.\d+)?)(?:\*(\d+(?:\.\d+)?))?$/);
    if(!m||!pend.length){bad++;pend=[];return;}
    var amt=parseFloat(m[1])+parseFloat(m[2]||0);
    pend.forEach(function(x){ if(/^\d{1,3}$/.test(x)&&amt>0){n++;tot+=amt;}else bad++; }); pend=[];
  });
  bad+=pend.length;
  box.textContent=t.trim()?('อ่านได้ '+n+' เลข ยอดรวม '+tot.toLocaleString('th-TH',{minimumFractionDigits:2})+' บาท'+(bad?' · ⚠️ มี '+bad+' จุดที่อ่านไม่ได้':'')):'';
}
function setPreview(nums){
  var box=document.getElementById('previewContent'); if(!box) return; box.textContent='';
  var s=document.createElement('span'); s.className='text-primary fw-bold'; s.style.wordBreak='break-all'; s.textContent=nums||'-'; box.appendChild(s);
  var d=document.createElement('div'); d.className='w-100 mt-1';
  d.textContent='➡️ บน '+(val('topAmtInput')||'0')+' | ล่าง '+(val('botAmtInput')||'0'); box.appendChild(d);
}
function resetPreview(){ baseNum=''; var box=document.getElementById('previewContent'); box.textContent='preview:-'; }
function refreshPreview(){ baseNum=val('mainNumInput'); setPreview(baseNum); }
function generated(nums){ document.getElementById('mainNumInput').value=nums; setPreview(nums); }
function apply6Box(){
  var n=baseNum.trim(); if(!/^[0-9]{2,3}$/.test(n)){alert('กรุณากรอกตัวเลข 2 หลัก หรือ 3 หลัก');return;}
  var perms=new Set(), a=n.split(''), len=a.length;
  (function p(l){ if(l===len-1){perms.add(a.join(''));return;} for(var i=l;i<len;i++){[a[l],a[i]]=[a[i],a[l]];p(l+1);[a[l],a[i]]=[a[i],a[l]];} })(0);
  generated(Array.from(perms).join(','));
}
function digit1(){ var d=baseNum.trim(); if(!/^[0-9]$/.test(d)){alert('กรุณากรอกตัวเลข 1 หลัก');return null;} return d; }
function apply19Door(){ var d=digit1(); if(d===null) return; var o=[];
  for(var i=0;i<=9;i++){var a=d+i,b=i+d; if(o.indexOf(a)<0)o.push(a); if(o.indexOf(b)<0)o.push(b);} generated(o.join(',')); }
function applyFrontRoot(){ var d=digit1(); if(d===null) return; var o=[]; for(var i=0;i<=9;i++)o.push(d+i); generated(o.join(',')); }
function applyBackRoot(){ var d=digit1(); if(d===null) return; var o=[]; for(var i=0;i<=9;i++)o.push(i+d); generated(o.join(',')); }
</script>
"""

BILL_PRINT_TEMPLATE = """
<!DOCTYPE html>
<html lang="th">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>พิมพ์สลิปบิล</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <style>
        body { background-color: #f8f9fa; }
        .slip-container { max-width: 320px; margin: 20px auto; background: #fff; padding: 15px; border: 1px dashed #ccc; box-shadow: 0 0 10px rgba(0,0,0,0.1); font-family: 'Courier New', Courier, monospace; }
        .text-center { text-align: center; }
        .fw-bold { font-weight: bold; }
        .dashed-line { border-top: 1px dashed #000; margin: 10px 0; }
        .table-slip { width: 100%; font-size: 0.85rem; margin-bottom: 10px;}
        .table-slip th, .table-slip td { padding: 2px 0; }
        .table-slip th { border-bottom: 1px dashed #000; }
        .btn-print { width: 100%; font-weight: bold; margin-bottom: 10px; font-family: sans-serif; }
        @media print {
            body { background: none; }
            .slip-container { box-shadow: none; border: none; margin: 0; padding: 0; }
            .no-print { display: none !important; }
        }
    </style>
</head>
<body>
    {% if chat_note %}<div class="alert alert-info text-center fw-bold m-2 no-print">{{ chat_note }}</div>{% endif %}
    <div class="slip-container">
        <div class="text-center fw-bold fs-5">{{ lotto_title }}</div>
        <div class="text-center small">งวดวันที่: {{ draw_date }}</div>
        <div class="text-center small mt-1">ผู้ซื้อ: {{ customer_name }}</div>
        <div class="text-center small">แคชเชียร์: {{ username }}</div>
        <div class="text-center fw-bold mt-2">{{ bill_no }}</div>
        <div class="text-center small">{{ timestamp }}</div>
        
        <div class="dashed-line"></div>
        <table class="table-slip">
            <thead>
                <tr><th style="text-align:left;">เลข</th><th style="text-align:left;">ประเภท</th><th style="text-align:right;">ราคา</th></tr>
            </thead>
            <tbody>
                {% for item in bill_items %}
                <tr>
                    <td style="text-align:left;" class="fw-bold">{{ item.num }}</td>
                    <td style="text-align:left;">{{ item.type }}</td>
                    <td style="text-align:right;">{{ "{:,.0f}".format(item.amount) }}</td>
                </tr>
                {% endfor %}
            </tbody>
        </table>
        <div class="dashed-line"></div>
        
        <div style="display: flex; justify-content: space-between; font-size: 0.85rem;">
            <span>ยอดรวม:</span> <span>{{ "{:,.2f}".format(total_amt) }}</span>
        </div>
        <div style="display: flex; justify-content: space-between; font-size: 0.85rem;">
            <span>ส่วนลด:</span> <span>-{{ "{:,.2f}".format(total_disc) }}</span>
        </div>
        <div class="dashed-line"></div>
        <div style="display: flex; justify-content: space-between; font-size: 1.1rem; font-weight: bold;">
            <span>ยอดสุทธิ:</span> <span>{{ "{:,.2f}".format(total_net) }}</span>
        </div>
        <div class="text-center small mt-3">--- ขอให้โชคดี ---</div>
    </div>
    
    <div class="container no-print" style="max-width: 320px; margin: 0 auto;">
        <button onclick="window.print()" class="btn btn-dark btn-print">🖨️ พิมพ์สลิป (Print)</button>
        <a href="/buy?user={{ username }}&draw={{ draw_date_raw|urlencode }}&selected={{ selected_target_raw|urlencode }}" class="btn btn-primary btn-print">⬅️ กลับไปหน้าซื้อเลข (ลูกค้าเดิม)</a>
    </div>
</body>
</html>
"""

REPORTS_CONTENT = """
<div class="card shadow p-4 mb-4">
    <h2 class="text-primary mb-4 fw-bold">📈 รายงานสรุปยอดขายรวมทั้งระบบ</h2>
    <div class="row text-center">
        <div class="col-md-6 mb-2"><div class="p-3 bg-white border border-primary rounded shadow-sm"><h5>ยอดขายรวมทั้งหมด</h5><h2 class="text-primary fw-bold">฿{{ "{:,.2f}".format(rep_total_sales) }}</h2></div></div>
        <div class="col-md-6 mb-2"><div class="p-3 bg-white border border-success rounded shadow-sm"><h5>ยอดสุทธิทั้งหมด</h5><h2 class="text-success fw-bold">฿{{ "{:,.2f}".format(rep_total_net) }}</h2></div></div>
    </div>
</div>

<div class="card shadow p-4">
    <h4 class="text-dark mb-3 fw-bold"><i class="fa-solid fa-users"></i> สรุปยอดขายแยกตามรายบุคคล (แจกแจงตามประเภทหวย)</h4>
    <div class="accordion" id="accordionReports">
        {% for u, data in report_data.items() %}
        <div class="accordion-item mb-2 border rounded">
            <h2 class="accordion-header" id="heading{{ loop.index }}">
                <button class="accordion-button {% if not loop.first %}collapsed{% endif %} fw-bold bg-light" type="button" data-bs-toggle="collapse" data-bs-target="#collapse{{ loop.index }}" aria-expanded="{% if loop.first %}true{% else %}false{% endif %}">
                    <div class="d-flex justify-content-between w-100 pe-3">
                        <span>👤 ผู้ใช้ / เอเย่นต์: <span class="text-primary">{{ u }}</span></span>
                        <span>ยอดขายรวม: <span class="text-danger fw-bold">฿{{ "{:,.2f}".format(data.total_amt) }}</span></span>
                    </div>
                </button>
            </h2>
            <div id="collapse{{ loop.index }}" class="accordion-collapse collapse {% if loop.first %}show{% endif %}" data-bs-parent="#accordionReports">
                <div class="accordion-body">
                    <table class="table table-sm table-bordered text-center align-middle mb-0">
                        <thead class="table-secondary">
                            <tr><th>ประเภทหวย (งวด)</th><th>ยอดขายรวมของหวยนี้</th></tr>
                        </thead>
                        <tbody>
                            {% for lotto_name, amt in data.breakdown.items() %}
                            <tr>
                                <td class="text-start ps-3 fw-bold">{{ lotto_name }}</td>
                                <td class="text-danger fw-bold">฿{{ "{:,.2f}".format(amt) }}</td>
                            </tr>
                            {% endfor %}
                        </tbody>
                        <tfoot class="table-light">
                            <tr><td class="text-end fw-bold">ยอดสุทธิที่ต้องส่ง:</td><td class="text-success fw-bold fs-6">฿{{ "{:,.2f}".format(data.total_net) }}</td></tr>
                        </tfoot>
                    </table>
                </div>
            </div>
        </div>
        {% else %}
        <div class="text-center text-muted py-3">ยังไม่มีข้อมูลการขายในระบบ</div>
        {% endfor %}
    </div>
</div>
"""

RESULTS_CONTENT = """
<div class="card shadow p-4 mb-4">
    <h2 class="text-success mb-3 fw-bold">🏆 บันทึกผลการออกรางวัลประจำงวด</h2>
    <form method="POST" action="/save-results" class="row g-3">
        <input type="hidden" name="user" value="{{ username }}">
        <input type="hidden" name="draw" value="{{ draw_date }}">
        <div class="col-md-6">
            <label class="form-label fw-bold text-dark">รางวัลที่ 1 (3 ตัวตรง):</label>
            <input type="text" name="prize_1" class="form-control form-control-lg" value="{{ prize_1 }}" required>
        </div>
        <div class="col-md-6">
            <label class="form-label fw-bold text-dark">เลขท้าย 2 ตัว:</label>
            <input type="text" name="bottom_2" class="form-control form-control-lg" value="{{ bottom_2 }}" required>
        </div>
        <div class="col-12">
            <button type="submit" class="btn btn-success btn-lg w-100 fw-bold">💾 บันทึกและคำนวณผลชนะ/แพ้</button>
        </div>
    </form>
</div>

<div class="card shadow p-4">
    <h3 class="text-primary mb-3 fw-bold">📊 รายงานสรุปผลรางวัล (แพ้/ชนะ)</h3>
    <div class="row text-center mb-4">
        <div class="col-md-6 mb-2"><div class="p-3 bg-white border rounded shadow-sm"><h5>จ่ายเงินรางวัลรวม</h5><h3 class="text-danger fw-bold">฿{{ "{:,.2f}".format(total_payout) }}</h3></div></div>
        <div class="col-md-6 mb-2"><div class="p-3 bg-warning text-dark border rounded shadow-sm"><h5>กำไรสุทธิ (หลังหักจ่าย)</h5><h3 class="fw-bold">฿{{ "{:,.2f}".format(total_net - total_payout) }}</h3></div></div>
    </div>
    <div class="table-responsive">
        <table class="table table-striped table-bordered text-center align-middle">
            <thead class="table-dark">
                <tr><th>ลูกค้า</th><th>ผู้บันทึก</th><th>หมายเลข</th><th>ประเภท</th><th>ยอดซื้อ</th><th>เงินรางวัลที่ได้รับ</th></tr>
            </thead>
            <tbody>
                {% for w in winners %}
                <tr>
                    <td><b>{{ w[0] }}</b></td><td><span class="badge bg-secondary">{{ w[1] }}</span></td><td><code class="fs-5">{{ w[2] }}</code></td><td>{{ w[3] }}</td><td>{{ "{:,.2f}".format(w[4] | float) }}</td><td class="text-success fw-bold fs-5">฿{{ "{:,.2f}".format(w[6] | float) }}</td>
                </tr>
                {% else %}
                <tr><td colspan="6" class="text-muted">ยังไม่มีผู้ถูกรางวัลในงวดนี้</td></tr>
                {% endfor %}
            </tbody>
        </table>
    </div>
</div>
"""

CUSTOMER_CONTENT = """
<div class="row">
    <div class="col-md-5 mb-4">
        <div class="card shadow p-4">
            {% if edit_customer %}
                <h4 class="text-warning mb-3 fw-bold">✏️ แก้ไขลูกค้า</h4>
                <form method="POST" action="/update-customer">
                    <input type="hidden" name="user" value="{{ username }}">
                    <input type="hidden" name="draw" value="{{ draw_date }}">
                    <input type="hidden" name="customer_id" value="{{ edit_customer[0] }}">
                    <div class="mb-3"><label class="form-label fw-bold">ชื่อลูกค้า:</label><input type="text" name="name" class="form-control" value="{{ edit_customer[1] }}" required></div>
                    <div class="row mb-3">
                        <div class="col"><label class="form-label small">ส่วนลด 3ตัว(%):</label><input type="number" step="0.01" name="disc_3d" class="form-control" value="{{ edit_customer[9] or 0 }}"></div>
                        <div class="col"><label class="form-label small">ส่วนลด 2ตัว(%):</label><input type="number" step="0.01" name="disc_2d" class="form-control" value="{{ edit_customer[10] or 0 }}"></div>
                        <div class="col"><label class="form-label small">ส่วนลดวิ่ง(%):</label><input type="number" step="0.01" name="disc_run" class="form-control" value="{{ edit_customer[8] or 0 }}"></div>
                    </div>
                    <div class="row mb-3">
                        <div class="col"><label class="form-label small">ส่วนลดรวม(%) (ใช้เมื่อช่องแยก = 0):</label><input type="number" step="0.01" name="disc_total" class="form-control" value="{{ edit_customer[2] or 0 }}"></div>
                    </div>
                    <div class="row mb-3">
                        <div class="col"><label class="form-label small">จ่าย 3ตรง:</label><input type="number" step="0.01" name="pay_3d" class="form-control" value="{{ edit_customer[3] or 500 }}"></div>
                        <div class="col"><label class="form-label small">จ่าย 3โต๊ด:</label><input type="number" step="0.01" name="pay_3tod" class="form-control" value="{{ edit_customer[4] or 100 }}"></div>
                        <div class="col"><label class="form-label small">จ่าย 2ตัว:</label><input type="number" step="0.01" name="pay_2d" class="form-control" value="{{ edit_customer[5] or 70 }}"></div>
                    </div>
                    <div class="row mb-3">
                        <div class="col"><label class="form-label small">จ่ายวิ่งบน:</label><input type="number" step="0.01" name="pay_run_top" class="form-control" value="{{ edit_customer[6] or 3 }}"></div>
                        <div class="col"><label class="form-label small">จ่ายวิ่งล่าง:</label><input type="number" step="0.01" name="pay_run_bot" class="form-control" value="{{ edit_customer[7] or 4 }}"></div>
                    </div>
                    <button type="submit" class="btn btn-warning w-100 fw-bold mb-2">💾 บันทึกแก้ไข</button>
                    <a href="/customers?user={{ username }}&draw={{ draw_date|urlencode }}" class="btn btn-outline-secondary w-100 fw-bold">ยกเลิก</a>
                </form>
            {% else %}
                <h4 class="text-success mb-3 fw-bold">➕ เพิ่มลูกค้าใหม่</h4>
                <form method="POST" action="/save-customer">
                    <input type="hidden" name="user" value="{{ username }}">
                    <input type="hidden" name="draw" value="{{ draw_date }}">
                    <div class="mb-3"><label class="form-label fw-bold">ชื่อลูกค้า:</label><input type="text" name="name" class="form-control" required></div>
                    <div class="row mb-3">
                        <div class="col"><label class="form-label small">ส่วนลด 3ตัว(%):</label><input type="number" step="0.01" name="disc_3d" class="form-control" value="0"></div>
                        <div class="col"><label class="form-label small">ส่วนลด 2ตัว(%):</label><input type="number" step="0.01" name="disc_2d" class="form-control" value="0"></div>
                        <div class="col"><label class="form-label small">ส่วนลดวิ่ง(%):</label><input type="number" step="0.01" name="disc_run" class="form-control" value="0"></div>
                    </div>
                    <div class="row mb-3">
                        <div class="col"><label class="form-label small">ส่วนลดรวม(%) (ใช้เมื่อช่องแยก = 0):</label><input type="number" step="0.01" name="disc_total" class="form-control" value="0"></div>
                    </div>
                    <div class="row mb-3">
                        <div class="col"><label class="form-label small">จ่าย 3ตรง:</label><input type="number" step="0.01" name="pay_3d" class="form-control" value="500"></div>
                    <div class="col"><label class="form-label small">จ่าย 3โต๊ด:</label><input type="number" step="0.01" name="pay_3tod" class="form-control" value="100"></div>
                        <div class="col"><label class="form-label small">จ่าย 2ตัว:</label><input type="number" step="0.01" name="pay_2d" class="form-control" value="70"></div>
                    </div>
                    <div class="row mb-3">
                        <div class="col"><label class="form-label small">จ่ายวิ่งบน:</label><input type="number" step="0.01" name="pay_run_top" class="form-control" value="3"></div>
                        <div class="col"><label class="form-label small">จ่ายวิ่งล่าง:</label><input type="number" step="0.01" name="pay_run_bot" class="form-control" value="4"></div>
                    </div>
                    <button type="submit" class="btn btn-success w-100 fw-bold">บันทึกลูกค้า</button>
                </form>
            {% endif %}
        </div>
    </div>
    <div class="col-md-7">
        <div class="card shadow p-4">
            <h4 class="text-primary mb-3 fw-bold">👥 รายชื่อลูกค้า</h4>
            <div class="table-responsive">
                <table class="table table-striped table-bordered text-center align-middle" style="font-size: 0.85rem;">
                    <thead class="table-dark">
                        <tr><th>ID</th><th>ชื่อ</th><th>จ่าย 3ตรง</th><th>จ่าย 2ตัว</th><th>วิ่งบน</th><th>วิ่งล่าง</th><th>ลด 3ตัว%</th><th>ลด 2ตัว%</th><th>ลดวิ่ง%</th><th>ลดรวม%</th><th>จัดการ</th></tr>
                    </thead>
                    <tbody>
                        {% for c in customers_list %}
                        <tr>
                            <td>{{ c[0] }}</td><td><b>{{ c[1] }}</b></td><td>{{ c[3] or 500 }}</td><td>{{ c[5] or 70 }}</td><td class="text-success fw-bold">{{ c[6] or 3 }}</td><td class="text-success fw-bold">{{ c[7] or 4 }}</td><td>{{ c[9] or 0 }}</td><td>{{ c[10] or 0 }}</td><td>{{ c[8] or 0 }}</td><td>{{ c[2] or 0 }}</td>
                            <td><a href="/customers?user={{ username }}&draw={{ draw_date|urlencode }}&edit_id={{ c[0] }}" class="btn btn-warning btn-sm fw-bold">✏️ แก้ไข</a></td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>
"""

USERS_CONTENT = """
<div class="row">
    <div class="col-md-5 mb-4">
        <div class="card shadow p-4">
            <h4 class="text-success mb-3 fw-bold">⚙️ สร้างสายงานสมาชิก</h4>
            <form method="POST" action="/save-user-level">
                <input type="hidden" name="user" value="{{ username }}">
                <input type="hidden" name="draw" value="{{ draw_date }}">
                <div class="mb-3"><label class="form-label fw-bold">Username:</label><input type="text" name="new_username" class="form-control" required></div>
                <div class="mb-3"><label class="form-label fw-bold">Password:</label><input type="password" name="new_password" class="form-control" required></div>
                <div class="mb-3">
                    <label class="form-label fw-bold">ระดับสิทธิ์ (Role):</label>
                    <select name="new_role" class="form-select">
                        <option value="Agent">Agent</option><option value="Member">Member</option>
                    </select>
                </div>
                <div class="row mb-3">
                    <div class="col"><label class="form-label small">ส่วนลด 3ตัว(%):</label><input type="number" step="0.01" name="disc_3d" class="form-control" value="0"></div>
                    <div class="col"><label class="form-label small">ส่วนลด 2ตัว(%):</label><input type="number" step="0.01" name="disc_2d" class="form-control" value="0"></div>
                    <div class="col"><label class="form-label small">ส่วนลดวิ่ง(%):</label><input type="number" step="0.01" name="disc_run" class="form-control" value="0"></div>
                    <div class="col"><label class="form-label small">ส่วนลดรวม(%):</label><input type="number" step="0.01" name="disc_total" class="form-control" value="0"></div>
                </div>
                <div class="row mb-3">
                    <div class="col"><label class="form-label small">จ่าย 3ตรง:</label><input type="number" step="0.01" name="pay_3d" class="form-control" value="500"></div>
                    <div class="col"><label class="form-label small">จ่าย 3โต๊ด:</label><input type="number" step="0.01" name="pay_3tod" class="form-control" value="100"></div>
                    <div class="col"><label class="form-label small">จ่าย 2ตัว:</label><input type="number" step="0.01" name="pay_2d" class="form-control" value="70"></div>
                </div>
                <button type="submit" class="btn btn-success w-100 fw-bold py-2">💾 บันทึกสมาชิก</button>
            </form>
        </div>
    </div>
    <div class="col-md-7">
        <div class="card shadow p-4">
            <h4 class="text-primary mb-3 fw-bold">🗂️ รายชื่อสมาชิกใต้สายงาน</h4>
            <div class="table-responsive">
                <table class="table table-striped table-bordered text-center align-middle" style="font-size: 0.85rem;">
                    <thead class="table-dark">
                        <tr><th>ID</th><th>Username</th><th>สิทธิ์</th><th>จ่าย 3ตรง</th><th>จ่าย 2ตัว</th></tr>
                    </thead>
                    <tbody>
                        {% for u in users_list %}
                        <tr>
                            <td>{{ u[0] }}</td><td><b>{{ u[1] }}</b></td><td><span class="badge bg-secondary">{{ u[2] }}</span></td><td>{{ u[8] or 500 }}</td><td>{{ u[10] or 70 }}</td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>
"""

PASSWORD_TEMPLATE = """
<div class="row justify-content-center">
    <div class="col-md-6">
        <div class="card shadow p-4 border">
            <h3 class="text-primary mb-3 fw-bold">🔑 เปลี่ยนรหัสผ่าน</h3>
            <form method="POST" action="/update-password">
                <input type="hidden" name="user" value="{{ username }}">
                <input type="hidden" name="draw" value="{{ draw_date }}">
                <div class="mb-3"><label class="form-label fw-bold">รหัสผ่านปัจจุบัน:</label><input type="password" name="old_password" class="form-control" required></div>
                <div class="mb-3"><label class="form-label fw-bold">รหัสผ่านใหม่:</label><input type="password" name="new_password" class="form-control" required></div>
                <div class="mb-3"><label class="form-label fw-bold">ยืนยันรหัสผ่านใหม่:</label><input type="password" name="confirm_password" class="form-control" required></div>
                <button type="submit" class="btn btn-primary w-100 fw-bold py-2">💾 บันทึกรหัสผ่าน</button>
            </form>
        </div>
    </div>
</div>
"""

DASHBOARD_CONTENT = """
<div class="card shadow p-4 mb-4">
    <h2 class="text-primary mb-3 fw-bold"><i class="fa-solid fa-chart-pie"></i> แดชบอร์ดสรุปยอดขาย</h2>
    
    <!-- ฟอร์มเลือกช่วงเวลา -->
    <form method="GET" action="/dashboard" class="row g-3 mb-4 bg-light p-3 border rounded shadow-sm">
        <input type="hidden" name="user" value="{{ username }}">
        <input type="hidden" name="draw" value="{{ draw_date }}">
        <div class="col-md-4">
            <label class="form-label fw-bold text-dark">📅 ตั้งแต่วันที่:</label>
            <input type="date" name="start_date" class="form-control" value="{{ start_date }}">
        </div>
        <div class="col-md-4">
            <label class="form-label fw-bold text-dark">📅 ถึงวันที่:</label>
            <input type="date" name="end_date" class="form-control" value="{{ end_date }}">
        </div>
        <div class="col-md-4 d-flex align-items-end">
            <button type="submit" class="btn btn-primary w-100 fw-bold"><i class="fa-solid fa-magnifying-glass"></i> ค้นหาข้อมูล</button>
        </div>
    </form>

    <!-- สรุปยอดรวม -->
    <div class="row text-center mb-4">
        <div class="col-md-6 mb-2">
            <div class="p-3 bg-white border border-primary border-2 rounded shadow-sm">
                <h5 class="text-muted fw-bold">ยอดขายรวมช่วงเวลาที่เลือก</h5>
                <h1 class="text-primary fw-bold">฿{{ "{:,.2f}".format(total_sales) }}</h1>
            </div>
        </div>
        <div class="col-md-6 mb-2">
            <div class="p-3 bg-white border border-success border-2 rounded shadow-sm">
                <h5 class="text-muted fw-bold">ยอดสุทธิรวม</h5>
                <h1 class="text-success fw-bold">฿{{ "{:,.2f}".format(total_net) }}</h1>
            </div>
        </div>
    </div>
</div>

<div class="row">
    <!-- รายละเอียดแบ่งตามผู้ใช้ -->
    <div class="col-md-6 mb-4">
        <div class="card shadow p-3 h-100 border-0">
            <h5 class="text-dark fw-bold mb-3"><i class="fa-solid fa-users"></i> ยอดขายแยกตามผู้ใช้ / เอเย่นต์</h5>
            <ul class="list-group list-group-flush">
                {% for user_sale in user_sales %}
                <li class="list-group-item d-flex justify-content-between align-items-center bg-transparent">
                    <span class="fw-bold text-dark">{{ user_sale[0] }}</span>
                    <span class="badge bg-primary rounded-pill fs-6 px-3 py-2 shadow-sm">฿{{ "{:,.2f}".format(user_sale[1]) }}</span>
                </li>
                {% else %}
                <li class="list-group-item text-muted text-center">ไม่มีข้อมูลในช่วงเวลานี้</li>
                {% endfor %}
            </ul>
        </div>
    </div>
    
    <!-- รายละเอียดแบ่งตามประเภทหวย -->
    <div class="col-md-6 mb-4">
        <div class="card shadow p-3 h-100 border-0">
            <h5 class="text-dark fw-bold mb-3"><i class="fa-solid fa-ticket"></i> ยอดขายแยกตามประเภทหวย</h5>
            <ul class="list-group list-group-flush">
                {% for lotto_sale in lotto_sales %}
                <li class="list-group-item d-flex justify-content-between align-items-center bg-transparent">
                    <span class="fw-bold text-dark">{{ lotto_sale[0] }}</span>
                    <span class="badge bg-danger rounded-pill fs-6 px-3 py-2 shadow-sm">฿{{ "{:,.2f}".format(lotto_sale[1]) }}</span>
                </li>
                {% else %}
                <li class="list-group-item text-muted text-center">ไม่มีข้อมูลในช่วงเวลานี้</li>
                {% endfor %}
            </ul>
        </div>
    </div>
</div>
"""

AUDIT_ALL_CONTENT = """
<div class="card shadow p-4">
    <h2 class="text-primary mb-4 fw-bold">🔍 ตรวจสอบรายการซื้อทั้งหมดในระบบ</h2>
    <div class="table-responsive">
        <table class="table table-striped table-bordered text-center align-middle">
            <thead class="table-dark">
                <tr><th>เวลาทำรายการ</th><th>เลขที่บิล</th><th>ผู้บันทึก</th><th>ลูกค้า</th><th>ประเภท</th><th>หมายเลข</th><th>ยอดซื้อ</th><th>อัตราจ่าย</th></tr>
            </thead>
            <tbody>
                {% for r in audit_rows %}
                <tr>
                    <td><small>{{ r[2] }}</small></td><td><code>{{ r[7] }}</code></td><td><span class="badge bg-secondary">{{ r[3] }}</span></td><td><b>{{ r[5] }}</b></td><td>{{ r[9] }}</td><td><b class="text-primary">{{ r[8] }}</b></td><td>{{ "{:,.2f}".format(r[10] | float) }}</td><td><span class="badge bg-success">{{ r[14] }}</span></td>
                </tr>
                {% endfor %}
            </tbody>
        </table>
    </div>
</div>
"""

AUDIT_DISCOUNT_CONTENT = """
<div class="card shadow p-4">
    <h2 class="text-primary mb-3 fw-bold">🔍 ตรวจสอบส่วนลดลูกค้า</h2>
    <div class="table-responsive mt-3">
        <table class="table table-striped table-bordered text-center align-middle">
            <thead class="table-dark">
                <tr><th>เวลา</th><th>เลขที่บิล</th><th>ลูกค้า</th><th>ประเภท</th><th>หมายเลข</th><th>ยอดซื้อ</th><th>ส่วนลด</th><th>ยอดสุทธิ</th></tr>
            </thead>
            <tbody>
                {% for r in discount_rows %}
                <tr>
                    <td><small>{{ r[2] }}</small></td><td><code>{{ r[7] }}</code></td><td><b>{{ r[5] }}</b></td><td>{{ r[9] }}</td><td><b class="text-primary">{{ r[8] }}</b></td><td>{{ "{:,.2f}".format(r[10] | float) }}</td><td class="text-danger fw-bold">{{ "{:,.2f}".format(r[12] | float) }}</td><td class="text-success fw-bold">{{ "{:,.2f}".format(r[13] | float) }}</td>
                </tr>
                {% endfor %}
            </tbody>
        </table>
    </div>
</div>
"""

DB_INSPECTOR_TEMPLATE = """
<div class="card shadow p-4">
    <h2 class="text-primary mb-3 fw-bold">🗄️ Database Inspector</h2>
    <form method="GET" action="/db-inspector" class="mb-4">
        <input type="hidden" name="user" value="{{ username }}">
        <input type="hidden" name="draw" value="{{ draw_date }}">
        <select name="table_name" class="form-select form-select-lg" onchange="this.form.submit()">
            {% for t in tables %}
                <option value="{{ t }}" {% if selected_table == t %}selected{% endif %}>{{ t }}</option>
            {% endfor %}
        </select>
    </form>
    {% if selected_table %}
        <div class="table-responsive">
            <table class="table table-striped table-bordered text-center">
                <thead class="table-dark">
                    <tr>{% for col in columns %}<th>{{ col }}</th>{% endfor %}</tr>
                </thead>
                <tbody>
                    {% for r in rows %}
                    <tr>{% for val in r %}<td>{{ val }}</td>{% endfor %}</tr>
                    {% endfor %}
                </tbody>
            </table>
        </div>
    {% endif %}
</div>
"""

# ================= Routes เริ่มต้น =================

@app.get("/", response_class=HTMLResponse)
def index():
    return RedirectResponse(url="/login")

@app.get("/login", response_class=HTMLResponse)
def login_page(error: str = None):
    return Template(LOGIN_TEMPLATE).render(error=error)

@app.post("/login")
def login_action(request: Request, username: str = Form(...), password: str = Form(...)):
    key = f"{request.client.host if request.client else '?'}|{username.lower()}"
    now = time.time()
    fails = [t for t in _LOGIN_FAILS.get(key, []) if now - t < 300]
    _LOGIN_FAILS[key] = fails
    if len(fails) >= 5:
        return HTMLResponse(Template(LOGIN_TEMPLATE).render(error="ล็อกอินผิดหลายครั้ง กรุณารอ 5 นาทีแล้วลองใหม่"))
    try:
        conn = connect_db()
        c = conn.cursor()
        c.execute("SELECT username, password FROM Users WHERE username=%s", (username,))
        res = c.fetchone()
        conn.close()
    except Exception as e:
        print("login db error:", e)
        return HTMLResponse(Template(LOGIN_TEMPLATE).render(error="เชื่อมต่อฐานข้อมูลไม่ได้ กรุณาลองใหม่"))
    if res and common.verify_password(res[1], password):
        _LOGIN_FAILS.pop(key, None)
        resp = RedirectResponse(url="/campaigns?" + urlencode({"user": res[0]}), status_code=303)
        resp.set_cookie(common.SESSION_COOKIE, common.make_session(res[0]), max_age=common.SESSION_TTL,
                        httponly=True, samesite="lax", secure=COOKIE_SECURE)
        return resp
    fails.append(now)
    return HTMLResponse(Template(LOGIN_TEMPLATE).render(error="ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง!"))


_LOGIN_FAILS = {}

# ================= Routes หน้าหวยหลัก =================

@app.get("/campaigns", response_class=HTMLResponse)
def campaigns_page(user: str, edit_id: int = None, msg: str = None, error: str = None):
    try:
        conn = connect_db()
        c = conn.cursor()
        c.execute("SELECT role FROM Users WHERE username=%s", (user,))
        user_res = c.fetchone()
        role = user_res[0] if user_res else "Member"

        c.execute("SELECT id, lotto_name, draw_date, status, open_time, close_time, result_timestamp "
                  "FROM LotteryCampaigns ORDER BY id DESC LIMIT 400")
        rows = [dict(id=r[0], lotto_name=r[1], draw_date=r[2], status=r[3], open_time=r[4], close_time=r[5],
                     result_timestamp=r[6]) for r in c.fetchall()]
        missing_close = [{"id": r["id"], "draw_date": r["draw_date"]} for r in rows
                         if not r["close_time"] and r["status"] == "Active"]

        edit_campaign = None
        if edit_id and role == "Admin":
            c.execute("SELECT lotto_name, draw_date, status, id, close_time, open_time FROM LotteryCampaigns WHERE id=%s", (edit_id,))
            edit_campaign = c.fetchone()
        conn.close()

        def href(r):
            return "/buy?" + urlencode({"user": user, "draw": f"{common.clean_name(r['lotto_name'])} งวด {common.clean_name(r['draw_date'])}"})

        def actions(r):
            if role != "Admin":
                return []
            return [("✏️ แก้ไข", "/campaigns?" + urlencode({"user": user, "edit_id": r["id"]})),
                    ("🔁 เปิด/ปิดงวด", "/toggle-campaign?" + urlencode({"id": r["id"], "user": user}))]

        cards_html = common.render_campaign_cards(rows, href, actions, show_old_toggle=True)
        content = Template(CAMPAIGN_TEMPLATE).render(
            username=user, role=role, missing_close_time_campaigns=missing_close, edit_campaign=edit_campaign,
            cards_html=cards_html, now_local=get_thai_time().strftime("%Y-%m-%dT%H:%M"))
        return Template(LAYOUT).render(username=user, role=role, draw_date="หน้าหลักจัดการงวด", content=content, current_close_time=None, msg=msg, error=error)
    except Exception as e: return route_error(e)

def _campaign_times(user, open_time, close_time, back_extra=None):
    """ตรวจเวลาเปิด/ปิดรับ: ต้องระบุทั้งคู่ และเวลาปิดต้องหลังเวลาเปิด"""
    ot, ct = common.normalize_dt(open_time), common.normalize_dt(close_time)
    if not ot or not ct:
        return None, None, "กรุณาระบุเวลาเปิดรับและเวลาปิดรับให้ถูกต้อง"
    if ct <= ot:
        return None, None, "เวลาปิดรับต้องอยู่หลังเวลาเปิดรับ"
    return ot, ct, None


@app.post("/create-campaign")
def create_campaign(user: str = Form(...), lotto_name: str = Form(...), draw_date: str = Form(...),
                    open_time: str = Form(...), close_time: str = Form(...)):
    lotto_name, draw_date = common.clean_name(lotto_name), common.clean_name(draw_date)
    ot, ct, err = _campaign_times(user, open_time, close_time)
    if err or not lotto_name or not draw_date:
        return RedirectResponse(url="/campaigns?" + urlencode({"user": user, "error": err or "กรุณาระบุชื่อหวยและงวด"}), status_code=303)
    try:
        conn = connect_db()
        c = conn.cursor()
        c.execute("INSERT INTO LotteryCampaigns (lotto_name, draw_date, status, open_time, close_time) VALUES (%s, %s, 'Active', %s, %s)",
                  (lotto_name, draw_date, ot, ct))
        conn.commit(); conn.close()
        return RedirectResponse(url="/campaigns?" + urlencode({"user": user, "msg": "สร้างงวดหวยสำเร็จ"}), status_code=303)
    except Exception as e: return route_error(e)


from starlette.exceptions import HTTPException as _StarletteHTTPException


@app.exception_handler(_StarletteHTTPException)
async def _http_exc_logger(request: Request, exc):
    """บันทึก 404/405 ลง log (วิธี เส้นทาง หน้าที่ส่งมา) เพื่อไล่หาต้นเหตุ 405 และแสดงหน้าแจ้งที่อ่านง่าย"""
    if exc.status_code in (404, 405):
        print(f"WARN HTTP {exc.status_code}: {request.method} {request.url.path} referer={request.headers.get('referer')!r} "
              f"host={request.headers.get('host')!r} proto={request.headers.get('x-forwarded-proto')!r} build={common.BUILD}")
    if exc.status_code == 405:
        return HTMLResponse("<meta charset='utf-8'><div style='font-family:sans-serif;max-width:560px;margin:60px auto;text-align:center'>"
                            "<h3>⚠️ ส่งคำขอไม่สำเร็จ (405)</h3><p>เบราว์เซอร์ส่งคำขอผิดวิธี กรุณากลับไปหน้าเดิมแล้วกดปุ่มอีกครั้ง "
                            "หากยังเป็นอีก แจ้งผู้ดูแลพร้อมเวลา — ระบบบันทึกรายละเอียดไว้ใน log แล้ว</p><a href='/campaigns'>กลับหน้าเลือกงวด</a></div>", status_code=405)
    from fastapi.exception_handlers import http_exception_handler
    return await http_exception_handler(request, exc)

@app.get("/create-campaign")
@app.get("/update-campaign")
def campaign_form_get_fallback(request: Request, user: str = ""):
    """ถ้าเบราว์เซอร์ส่งฟอร์มมาเป็น GET (เช่น เปิดลิงก์ตรงๆ/โดน redirect) จะไม่ขึ้น 405 แต่พากลับหน้าจัดการงวดพร้อมแจ้งเตือน + บันทึก log"""
    print("WARN: GET", request.url.path, "(ควรเป็น POST) query=", dict(request.query_params))
    return RedirectResponse(url="/campaigns?" + urlencode({"user": user, "error": "ส่งฟอร์มไม่สำเร็จ (คำขอไม่ใช่ POST) กรุณากรอกแล้วกดปุ่มบนหน้านี้อีกครั้ง"}), status_code=303)

@app.post("/update-campaign")
def update_campaign(user: str = Form(...), campaign_id: int = Form(...), lotto_name: str = Form(...), draw_date: str = Form(...),
                    open_time: str = Form(...), close_time: str = Form(...)):
    lotto_name, draw_date = common.clean_name(lotto_name), common.clean_name(draw_date)
    ot, ct, err = _campaign_times(user, open_time, close_time)
    if err or not lotto_name or not draw_date:
        return RedirectResponse(url="/campaigns?" + urlencode({"user": user, "edit_id": campaign_id, "error": err or "กรุณาระบุชื่อหวยและงวด"}), status_code=303)
    try:
        conn = connect_db()
        c = conn.cursor()
        c.execute("UPDATE LotteryCampaigns SET lotto_name=%s, draw_date=%s, open_time=%s, close_time=%s WHERE id=%s",
                  (lotto_name, draw_date, ot, ct, campaign_id))
        conn.commit(); conn.close()
        return RedirectResponse(url="/campaigns?" + urlencode({"user": user, "msg": "แก้ไขสำเร็จ"}), status_code=303)
    except Exception as e: return route_error(e)

@app.get("/toggle-campaign")
def toggle_campaign(id: int, user: str):
    try:
        conn = connect_db()
        c = conn.cursor()
        c.execute("SELECT status FROM LotteryCampaigns WHERE id=%s", (id,))
        curr = c.fetchone()
        if curr:
            new_status = "Closed" if curr[0] == "Active" else "Active"
            c.execute("UPDATE LotteryCampaigns SET status=%s, result_timestamp=NULL WHERE id=%s", (new_status, id))
            conn.commit()
        conn.close()
    except Exception as e: return route_error(e)
    return RedirectResponse(url=f"/campaigns?user={_q(user)}", status_code=status.HTTP_303_SEE_OTHER)

# ================= Routes ระบบซื้อ และ เลขอั้น =================

@app.get("/blocked-numbers", response_class=HTMLResponse)
def blocked_numbers_page(user: str, draw: str, msg: str = None, error: str = None, edit_id: int = None):
    try:
        conn = connect_db()
        c = conn.cursor()
        c.execute("SELECT role FROM Users WHERE username=%s", (user,))
        role = c.fetchone()[0]
        if role != 'Admin': return RedirectResponse(url=f"/buy?user={_q(user)}&draw={_q(draw)}", status_code=status.HTTP_303_SEE_OTHER)
        c.execute("SELECT id, draw_date, raw_num, status, type, is_raw FROM BlockedNumbers WHERE (draw_date = %s OR draw_date ILIKE %s) ORDER BY id DESC", (draw, f"%{draw}%"))
        blocked_list = c.fetchall()
        edit_blocked = None
        if edit_id:
            c.execute("SELECT id, draw_date, raw_num, status, type FROM BlockedNumbers WHERE id = %s", (edit_id,))
            edit_blocked = c.fetchone()
        conn.close()
        close_t = get_current_campaign_close_time(draw)
        content = Template(BLOCKED_TEMPLATE).render(username=user, draw_date=draw, blocked_list=blocked_list, edit_blocked=edit_blocked)
        return Template(LAYOUT).render(username=user, role=role, draw_date=draw, content=content, msg=msg, error=error, current_close_time=close_t)
    except Exception as e: return route_error(e)

@app.post("/save-blocked")
def save_blocked(user: str = Form(...), draw: str = Form(...), raw_input: str = Form(...),
                 block_status: str = Form(..., alias="status")):
    lotto_name, _ = split_draw(draw)
    try:
        conn = connect_db()
        c = conn.cursor()
        cleaned = raw_input.replace('\r\n', ',').replace('\n', ',').replace(' ', ',')
        raw_numbers = [item.strip() for item in cleaned.split(',') if item.strip()]
        insert_data, seen = [], set()

        for num_str in raw_numbers:
            if not num_str.isdigit() or len(num_str) > 3:
                continue
            t_val = "3ตัว" if len(num_str) == 3 else ("2ตัว" if len(num_str) == 2 else "วิ่ง")
            if num_str not in seen:
                insert_data.append((draw.strip(), num_str, block_status, t_val, True, lotto_name or None))
                seen.add(num_str)
            for p_num in set("".join(p) for p in itertools.permutations(num_str)):
                if p_num not in seen:
                    insert_data.append((draw.strip(), p_num, block_status, t_val, False, lotto_name or None))
                    seen.add(p_num)

        if insert_data:
            c.executemany("INSERT INTO BlockedNumbers (draw_date, raw_num, status, type, is_raw, lotto_name) "
                          "VALUES (%s, %s, %s, %s, %s, %s)", insert_data)
        conn.commit()
        conn.close()
        return RedirectResponse(url="/blocked-numbers?" + urlencode({"user": user, "draw": draw, "msg": "บันทึกเลขอั้นสำเร็จ"}), status_code=303)
    except Exception as e:
        print("ข้อผิดพลาดในการบันทึกเลขอั้น:", e)
        return RedirectResponse(url="/blocked-numbers?" + urlencode({"user": user, "draw": draw, "error": "บันทึกไม่สำเร็จ"}), status_code=303)

@app.post("/update-blocked")
def update_blocked(user: str = Form(...), draw: str = Form(...), blocked_id: int = Form(...),
                   raw_num: str = Form(...), block_status: str = Form(..., alias="status")):
    try:
        conn = connect_db()
        c = conn.cursor()
        n = raw_num.strip()
        t_val = "3ตัว" if len(n) == 3 else ("2ตัว" if len(n) == 2 else ("วิ่ง" if len(n) == 1 else "อื่นๆ"))
        c.execute("UPDATE BlockedNumbers SET raw_num=%s, status=%s, type=%s, is_raw=TRUE WHERE id=%s",
                  (n, block_status, t_val, blocked_id))
        conn.commit()
        conn.close()
        return RedirectResponse(url="/blocked-numbers?" + urlencode({"user": user, "draw": draw, "msg": "แก้ไขสำเร็จ"}), status_code=303)
    except Exception as e:
        return route_error(e)

@app.get("/delete-blocked")
def delete_blocked(id: int, user: str, draw: str):
    try:
        conn = connect_db(); c = conn.cursor()
        c.execute("DELETE FROM BlockedNumbers WHERE id = %s", (id,))
        conn.commit(); conn.close()
    except Exception as e: return route_error(e)
    return RedirectResponse(url=f"/blocked-numbers?user={_q(user)}&draw={_q(draw)}", status_code=status.HTTP_303_SEE_OTHER)

@app.get("/clear-blocked")
def clear_blocked(user: str, draw: str):
    try:
        conn = connect_db(); c = conn.cursor()
        c.execute("DELETE FROM BlockedNumbers WHERE draw_date = %s OR draw_date ILIKE %s", (draw, f"%{draw}%"))
        conn.commit(); conn.close()
    except Exception as e: return route_error(e)
    return RedirectResponse(url=f"/blocked-numbers?user={_q(user)}&draw={_q(draw)}", status_code=status.HTTP_303_SEE_OTHER)

@app.get("/buy", response_class=HTMLResponse)
def buy_page(user: str, draw: str, selected: str = None, msg: str = None):
    try:
        conn = connect_db(); c = conn.cursor()
        c.execute("SELECT role FROM Users WHERE username=%s", (user,))
        role = c.fetchone()[0]
        draw_clean = draw.split("งวด ")[1].strip() if "งวด " in draw else draw
        _ln, _dc = split_draw(draw)
        if _ln:
            lotto_name_for_bill, draw_clean = _ln, _dc
        else:
            c.execute("SELECT lotto_name FROM LotteryCampaigns WHERE draw_date = %s OR draw_date ILIKE %s LIMIT 1", (draw_clean, f"%{draw_clean}%"))
            ln_res = c.fetchone()
            lotto_name_for_bill = ln_res[0] if ln_res else "หวยไม่ระบุ"
        
        # ทุกบทบาท (รวมแอดมิน) เห็นเฉพาะลูกค้าและบัญชีสายงานที่ "ตัวเองเป็นผู้สร้าง" (ไม่เจาะลึกลงไปชั้นถัดไป)
        c.execute("SELECT id, name, 'Customer' FROM Customers WHERE LOWER(owner_username)=LOWER(%s) ORDER BY name", (user,))
        custs = c.fetchall()
        me_row = common.get_user(c, user)
        agents = sorted([(r[0], r[1], 'User') for r in common.direct_children(c, me_row)], key=lambda x: x[1].lower())
        all_targets = custs + agents
        if not selected and all_targets: selected = f"{all_targets[0][0]}|{all_targets[0][1]}|{all_targets[0][2]}"
        
        c_id, c_type, customer_name_for_bill = None, None, ""
        preview_bill_no = "TH261026-X-BXX (กำลังประมวลผล)"
        if selected:
            parts = selected.split('|')
            c_id, customer_name_for_bill, c_type = parts[0], parts[1], parts[2]
            if not can_use_target(c, user, role, c_id, c_type):
                return RedirectResponse(url="/buy?" + urlencode({"user": user, "draw": draw}), status_code=303)
            customer_name_for_bill = common.get_target_name(c, c_type, int(c_id)) or ""
            preview_bill_no = common.generate_bill_no(c, lotto_name_for_bill, draw_clean, c_type, int(c_id))
            
        drafts, sum_amt, sum_disc, sum_net = [], 0.0, 0.0, 0.0
        if c_id:
            c.execute("SELECT id, num, amt_teng, status, type, payout_rate, discount, net FROM TempDraft "
                      "WHERE username=%s AND customer_id=%s AND customer_type=%s AND lotto_name=%s AND draw_date=%s ORDER BY id",
                      (user, c_id, c_type, lotto_name_for_bill, draw_clean))
            for row in c.fetchall():
                drafts.append(row)
                sum_amt += float(row[2] or 0)
                sum_disc += float(row[6] or 0)
                sum_net += float(row[7] or 0)
                
        if role == 'Admin': c.execute("SELECT * FROM Transactions WHERE (draw_date = %s OR draw_date ILIKE %s) ORDER BY id DESC LIMIT 15", (draw_clean, f"%{draw_clean}%"))
        else: c.execute("SELECT * FROM Transactions WHERE ((draw_date = %s OR draw_date ILIKE %s) AND username = %s) ORDER BY id DESC LIMIT 15", (draw_clean, f"%{draw_clean}%", user))
        recent_transactions = c.fetchall()
        draft_rows, dtot = common.group_draft(drafts)
        credit = None
        if c_id:
            acct = common.credit_account(c, c_type, int(c_id), me_row)
            if acct:
                credit = {"balance": common.credit_balance(c, acct[0], acct[1]), "name": common.get_target_name(c, acct[0], acct[1]) or "",
                          "who": "ของผู้ซื้อ" if acct == (c_type, int(c_id)) else "ของคุณ"}
        conn.close()
        
        b_closed, b_3d, b_2d = get_blocked_display_data(draw_clean, lotto_name_for_bill)
        close_t = get_current_campaign_close_time(draw_clean, lotto_name_for_bill)
        curr_time = get_thai_time().strftime("%d/%m/%Y %H:%M")
        _sel = parse_selected(selected)
        book_banner = common.book_banner(c, me_row, _sel[2], int(_sel[0]), f"/dealer?user={user}&draw={draw}") if _sel else ""
        content = Template(BUY_CONTENT).render(username=user, draw_date=draw, draw_date_clean=draw_clean, customers=all_targets, selected_target_raw=selected, drafts=drafts, draft_totals={"sum_amt": sum_amt, "sum_disc": sum_disc, "sum_net": sum_net}, block_closed=b_closed, block_3d=b_3d, block_2d=b_2d, recent_transactions=recent_transactions, lotto_name_for_bill=lotto_name_for_bill, customer_name_for_bill=customer_name_for_bill, preview_bill_no=preview_bill_no, preview_time=curr_time, draft_rows=draft_rows, dtot=dtot, credit=credit, book_banner=book_banner)
        return Template(LAYOUT).render(username=user, role=role, draw_date=draw, content=content, msg=msg, current_close_time=close_t)
    except Exception as e: return route_error(e)

MAX_ENTRIES = 3000


def _draft_prepare(c, user, draw, customer_info):
    """ตรวจสิทธิ์/งวด/เรต  คืน (ctx, None) หรือ (None, response)"""
    sel = parse_selected(customer_info)
    if not sel:
        return None, back_to_buy(user, draw, "", msg="ไม่ได้เลือกลูกค้า / สายงาน")
    c_id, _name, c_type = sel
    lotto_name, draw_clean = split_draw(draw)
    role = (common.get_user(c, user) or {}).get("role", "Member")
    if not can_use_target(c, user, role, c_id, c_type):
        return None, back_to_buy(user, draw, customer_info, msg="คุณไม่มีสิทธิ์บันทึกโพยให้ผู้ซื้อรายนี้")
    if not lotto_name:
        c.execute("SELECT lotto_name FROM LotteryCampaigns WHERE draw_date=%s OR draw_date ILIKE %s ORDER BY id DESC LIMIT 1",
                  (draw_clean, f"%{common.like_escape(draw_clean)}%"))
        r = c.fetchone()
        lotto_name = r[0] if r else ""
    c.execute("SELECT id, lotto_name, draw_date, status, close_time, open_time FROM LotteryCampaigns WHERE lotto_name=%s AND (draw_date=%s OR draw_date ILIKE %s) "
              "ORDER BY id DESC LIMIT 1", (lotto_name, draw_clean, f"%{common.like_escape(draw_clean)}%"))
    cr = c.fetchone()
    camp = {"id": cr[0], "lotto_name": cr[1], "draw_date": cr[2], "status": cr[3], "close_time": cr[4], "open_time": cr[5]} if cr else \
           {"id": None, "lotto_name": lotto_name, "draw_date": draw_clean, "status": "Active", "close_time": None, "open_time": None}
    if cr:
        ok, reason = common.campaign_open(camp)
        if not ok:
            return None, back_to_buy(user, draw, customer_info, msg=reason)
    camp["lotto_name"], camp["draw_date"] = lotto_name, draw_clean      # ใช้ค่าเดียวกับที่หน้าบันทึกโพยใช้ค้นโพยร่าง
    rates, _src = common.get_rates(c, common.target_key(c_type, int(c_id)), lotto_name)
    if not rates:
        return None, back_to_buy(user, draw, customer_info, msg="ไม่พบเรตของผู้ซื้อรายนี้")
    blocked = common.get_blocked_map_for(c, user, lotto_name, draw_clean)
    return dict(rates=rates, blocked=blocked, camp=camp, c_id=int(c_id), c_type=c_type), None


def _draft_save(c, ctx, user, draw, customer_info, entries, errors=()):
    rows, rejected, invalid = common.make_draft_rows(ctx["rates"], ctx["blocked"], entries, user, ctx["c_type"], ctx["c_id"], ctx["camp"], 1_000_000)
    if rows:
        c.executemany(
            "INSERT INTO TempDraft (username, customer_id, customer_type, num, amt_teng, type, payout_rate, "
            "discount, net, status, lotto_name, draw_date) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)", rows)
    warn = list(errors)
    if rejected:
        warn.append("เลขปิดรับ ไม่ได้บันทึก: " + ", ".join(dict.fromkeys(rejected))[:200])
    if invalid:
        warn.append("ข้อมูลไม่ถูกต้อง: " + ", ".join(dict.fromkeys(invalid))[:200])
    return back_to_buy(user, draw, customer_info, msg=" | ".join(warn) or (f"เพิ่ม {len(rows)} รายการ" if rows else "ไม่มีรายการที่บันทึกได้"))


@app.post("/add-draft")
def add_draft(user: str = Form(...), draw: str = Form(...), customer_info: str = Form(...),
              col_num: str = Form(None), col_teng: float = Form(0), col_tod: float = Form(0),
              raw_input: str = Form(None)):
    conn = connect_db()
    try:
        c = conn.cursor()
        ctx, bad = _draft_prepare(c, user, draw, customer_info)
        if bad:
            return bad
        entries, errors = [], []
        if col_num and col_num.strip():
            if col_teng <= 0 and col_tod <= 0:
                errors.append("กรุณาระบุจำนวนเงินอย่างน้อย 1 ช่อง")
            else:       # เลขหลายตัว (จากปุ่ม 6กลับ/รูด) ใช้ยอดเดียวกัน
                for n in dict.fromkeys(x for x in re.split(r"[,\s]+", col_num.strip()) if x):
                    entries.append((n, col_teng, col_tod))
        if raw_input and raw_input.strip():
            clean_raw = raw_input.strip().upper().replace(' ', '').replace('X', '*').replace('+', '*').replace('/', '*')
            hold = []
            for block in clean_raw.split(','):
                if not block:
                    continue
                if '=' in block:
                    num_str, amt_str = block.split('=', 1)
                    if num_str.strip():
                        hold.append(num_str.strip())
                    try:
                        if '*' in amt_str:
                            a_, b_ = amt_str.split('*', 1)
                            top, bot = float(a_ or 0), float(b_ or 0)
                        else:
                            top, bot = float(amt_str or 0), 0.0
                    except ValueError:
                        errors.append("ข้อมูลไม่ถูกต้อง: " + block)
                        hold = []
                        continue
                    entries += [(n, top, bot) for n in hold]
                    hold = []
                else:
                    hold.append(block.strip())
        if len(entries) > MAX_ENTRIES:
            return back_to_buy(user, draw, customer_info, msg=f"เพิ่มได้ครั้งละไม่เกิน {MAX_ENTRIES} รายการ")
        res = _draft_save(c, ctx, user, draw, customer_info, entries, errors[:5])
        conn.commit()
        return res
    except Exception as e:
        conn.rollback()
        print("add_draft error:", e)
        return back_to_buy(user, draw, customer_info, msg="บันทึกไม่สำเร็จ กรุณาลองใหม่")
    finally:
        conn.close()


@app.post("/import-extract")
async def import_extract_route(request: Request):
    form = await request.form()
    f = form.get("file")
    data = await f.read() if f is not None and hasattr(f, "read") else b""
    text, notes = common.import_extract(getattr(f, "filename", "") or "", data[: common.IMPORT_MAX_BYTES + 1])
    return JSONResponse({"text": text, "notes": notes})


@app.post("/quick-add")
def quick_add(user: str = Form(...), draw: str = Form(...), customer_info: str = Form(...), quick_text: str = Form("")):
    conn = connect_db()
    try:
        c = conn.cursor()
        ctx, bad = _draft_prepare(c, user, draw, customer_info)
        if bad:
            return bad
        entries, errors = common.parse_quick(quick_text[:200000])
        if len(entries) > MAX_ENTRIES:
            return back_to_buy(user, draw, customer_info, msg=f"คีย์ด่วนได้ครั้งละไม่เกิน {MAX_ENTRIES} รายการ")
        if not entries:
            return back_to_buy(user, draw, customer_info, msg=" | ".join(errors[:5]) or "ไม่พบรายการที่อ่านได้ (รูปแบบ: เลข=บน*ล่าง)")
        res = _draft_save(c, ctx, user, draw, customer_info, entries, errors[:5])
        conn.commit()
        return res
    except Exception as e:
        conn.rollback()
        print("quick_add error:", e)
        return back_to_buy(user, draw, customer_info, msg="บันทึกไม่สำเร็จ กรุณาลองใหม่")
    finally:
        conn.close()


@app.post("/delete-draft-group")
def delete_draft_group(user: str = Form(...), draw: str = Form(...), customer_info: str = Form(""), item_ids: str = Form("")):
    ids = [int(x) for x in item_ids.split(",") if x.strip().isdigit()]
    try:
        conn = connect_db(); c = conn.cursor()
        if ids:
            c.execute("DELETE FROM TempDraft WHERE id = ANY(%s) AND username = %s", (ids, user))
        conn.commit(); conn.close()
    except Exception as e:
        return route_error(e)
    return back_to_buy(user, draw, customer_info)

@app.get("/delete-draft-item")
def delete_draft_item(id: int, user: str, draw: str, selected: str):
    try:
        conn = connect_db(); c = conn.cursor()
        c.execute("DELETE FROM TempDraft WHERE id = %s AND username = %s", (id, user))
        conn.commit(); conn.close()
    except Exception as e:
        return route_error(e)
    return back_to_buy(user, draw, selected)

@app.get("/edit-draft-item", response_class=HTMLResponse)
def edit_draft_item_page(id: int, user: str, draw: str, selected: str):
    back = "/buy?" + urlencode({"user": user, "draw": draw, "selected": selected})
    try:
        conn = connect_db(); c = conn.cursor()
        c.execute("SELECT id, num, amt_teng, type FROM TempDraft WHERE id=%s AND username=%s", (id, user))
        item = c.fetchone(); conn.close()
        if not item:
            return RedirectResponse(url=back, status_code=status.HTTP_303_SEE_OTHER)
        e = lambda v: html.escape(str(v), quote=True)
        form_html = f"""<!DOCTYPE html><html lang="th"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>แก้ไขรายการร่าง</title><link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet"></head><body class="bg-light"><div class="container my-4" style="max-width: 500px;"><div class="card shadow p-4 border border-warning"><h4 class="text-warning mb-3 fw-bold">✏️ แก้ไขรายการร่าง</h4><form method="POST" action="/update-draft-item"><input type="hidden" name="id" value="{int(item[0])}"><input type="hidden" name="user" value="{e(user)}"><input type="hidden" name="draw" value="{e(draw)}"><input type="hidden" name="selected" value="{e(selected)}"><div class="mb-3"><label class="form-label fw-bold">หมายเลข:</label><input type="text" name="num" class="form-control" value="{e(item[1])}" required></div><div class="mb-3"><label class="form-label fw-bold">จำนวนเงิน:</label><input type="number" step="any" name="amount" class="form-control" value="{e(item[2])}" required></div><div class="mb-3"><label class="form-label fw-bold">ประเภท:</label><input type="text" class="form-control" value="{e(item[3])}" readonly></div><button type="submit" class="btn btn-warning w-100 fw-bold py-2 mb-2">💾 บันทึก</button><a href="{e(back)}" class="btn btn-outline-secondary w-100 fw-bold">ยกเลิก</a></form></div></div></body></html>"""
        return HTMLResponse(form_html)
    except Exception:
        return RedirectResponse(url=back, status_code=status.HTTP_303_SEE_OTHER)

@app.post("/update-draft-item")
def update_draft_item(id: int = Form(...), user: str = Form(...), draw: str = Form(...), selected: str = Form(...),
                      num: str = Form(...), amount: float = Form(...)):
    num = num.strip()
    conn = connect_db()
    try:
        c = conn.cursor()
        # อ่านข้อมูลจากแถวโพยร่างเอง (ไม่เชื่อค่า selected จากฟอร์ม)
        c.execute("SELECT type, customer_id, customer_type, lotto_name, draw_date FROM TempDraft WHERE id=%s AND username=%s", (id, user))
        row = c.fetchone()
        if not row:
            return back_to_buy(user, draw, selected, msg="ไม่พบรายการ")
        t_type, cid, ctype, lotto_name, draw_clean = row
        if lotto_name is None or draw_clean is None:
            lotto_name, draw_clean = split_draw(draw)
        need_len = 3 if "3ตัว" in t_type else (2 if "2ตัว" in t_type else 1)
        if not re.fullmatch(r"[0-9]{1,3}", num) or len(num) != need_len or not (0 < amount <= 1_000_000):
            return back_to_buy(user, draw, selected, msg=f"เลขต้องเป็นตัวเลข {need_len} หลัก และยอดเงิน 1-1,000,000")
        rates, _src = common.get_rates(c, common.target_key(ctype, int(cid)), lotto_name)
        if not rates:
            return back_to_buy(user, draw, selected, msg="ไม่พบเรตของผู้ซื้อรายนี้")
        kind = "3d" if "3ตัว" in t_type else ("2d" if "2ตัว" in t_type else "run")
        d = round(amount * common.disc_pct(rates, kind) / 100.0, 2)
        st = common.get_blocked_map_for(c, user, lotto_name, draw_clean).get(num, "ปกติ")
        if st == "ปิดรับ":
            return back_to_buy(user, draw, selected, msg=f"เลข {num} ปิดรับ")
        c.execute("UPDATE TempDraft SET num=%s, amt_teng=%s, discount=%s, net=%s, status=%s WHERE id=%s AND username=%s",
                  (num, amount, d, round(amount - d, 2), st, id, user))
        conn.commit()
    except Exception as e:
        conn.rollback()
        return route_error(e)
    finally:
        conn.close()
    return back_to_buy(user, draw, selected)

@app.get("/clear-draft")
def clear_draft(user: str, draw: str, selected: str):
    sel = parse_selected(selected)
    lotto_name, draw_clean = split_draw(draw)
    if sel:
        try:
            conn = connect_db(); c = conn.cursor()
            c.execute("DELETE FROM TempDraft WHERE username=%s AND customer_id=%s AND customer_type=%s "
                      "AND lotto_name=%s AND draw_date=%s", (user, sel[0], sel[2], lotto_name, draw_clean))
            conn.commit(); conn.close()
        except Exception as e:
            return route_error(e)
    return back_to_buy(user, draw, selected)

@app.post("/confirm-bill", response_class=HTMLResponse)
def confirm_bill(request: Request, user: str = Form(...), draw: str = Form(...), customer_info: str = Form(...), lotto_name: str = Form(...)):
    sel = parse_selected(customer_info)
    if not sel:
        return back_to_buy(user, draw, "", msg="ไม่ได้เลือกลูกค้า / สายงาน")
    c_id, _name, c_type = sel
    _ln, draw_clean = split_draw(draw)
    lotto_name = _ln or lotto_name.strip()
    conn = connect_db()
    try:
        c = conn.cursor()
        role = (common.get_user(c, user) or {}).get("role", "Member")
        if not can_use_target(c, user, role, c_id, c_type):
            return back_to_buy(user, draw, customer_info, msg="คุณไม่มีสิทธิ์ออกบิลให้ผู้ซื้อรายนี้")
        c_name = common.get_target_name(c, c_type, int(c_id)) or ""

        # 1) ตรวจงวด / เวลาปิดรับ ฝั่งเซิร์ฟเวอร์
        c.execute("SELECT status, close_time, open_time FROM LotteryCampaigns WHERE lotto_name=%s AND (draw_date=%s OR draw_date ILIKE %s) "
                  "ORDER BY id DESC LIMIT 1", (lotto_name, draw_clean, f"%{common.like_escape(draw_clean)}%"))
        camp = c.fetchone()
        if camp:
            ok, reason = common.campaign_open({"status": camp[0], "close_time": camp[1], "open_time": camp[2]})
            if not ok:
                return back_to_buy(user, draw, customer_info, msg=reason + " ไม่สามารถออกบิลได้")

        # 2) ดึงโพยร่าง (ล็อกแถวกันกดซ้ำ) — ใช้เรต/ส่วนลดที่คำนวณไว้ตอนเพิ่มโพย (รวมเรตแยกหวย)
        c.execute("SELECT id, num, type, amt_teng, payout_rate, discount, net FROM TempDraft "
                  "WHERE username=%s AND customer_id=%s AND customer_type=%s AND lotto_name=%s AND draw_date=%s "
                  "ORDER BY id FOR UPDATE", (user, c_id, c_type, lotto_name, draw_clean))
        drafts = c.fetchall()
        if not drafts:
            return back_to_buy(user, draw, customer_info, msg="ไม่มีรายการในโพยร่าง")

        # 3) เช็คเลขอั้นซ้ำอีกครั้ง
        blocked = common.get_blocked_map_for(c, user, lotto_name, draw_clean)
        closed_now = sorted({d[1] for d in drafts if blocked.get(d[1]) == "ปิดรับ"})
        if closed_now:
            return back_to_buy(user, draw, customer_info, msg="มีเลขที่เพิ่งปิดรับ กรุณาลบก่อน: " + ", ".join(closed_now))
        over_cap = common.dealer_cap_check(c, user, lotto_name, draw_clean, drafts)
        if over_cap:
            return back_to_buy(user, draw, customer_info, msg="เกินเพดานรับรายเลข กรุณาลดยอดหรือลบเลข: " + " | ".join(over_cap)[:300])

        bill_no = common.generate_bill_no(c, lotto_name, draw_clean, c_type, int(c_id))
        acct = common.credit_account(c, c_type, int(c_id), common.get_user(c, user))
        if acct:
            ok_c, why_c = common.credit_charge(c, acct, sum(float(d[6] or 0) for d in drafts), bill_no, user)
            if not ok_c:
                conn.rollback()
                return back_to_buy(user, draw, customer_info, msg=why_c)
        ts = get_thai_time().strftime("%d/%m/%Y %H:%M:%S")
        bill_items, tx_rows = [], []
        total_amt = total_disc = total_net = 0.0
        for did, n, t_type, amt, rate, disc, net in drafts:
            amt, disc, net = float(amt or 0), float(disc or 0), float(net or 0)
            tx_rows.append((draw_clean, ts, user, int(c_id), c_name, c_type, bill_no, n, t_type, amt,
                            blocked.get(n, "ปกติ"), disc, net, float(rate or 0), lotto_name))
            bill_items.append({"num": n, "type": t_type, "amount": amt})
            total_amt += amt; total_disc += disc; total_net += net
        c.executemany("INSERT INTO Transactions (draw_date, timestamp, username, customer_id, customer_name, customer_type, "
                      "bill_no, num, type, amount, status, discount, net, payout_rate, lotto_name) "
                      "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)", tx_rows)
        common.log_action(c, user, "bill_create", bill_no, f"{c_name} · {lotto_name} งวด {draw_clean} · {len(tx_rows)} รายการ · ยอด {total_amt:,.2f}", total_net)
        c.execute("DELETE FROM TempDraft WHERE id = ANY(%s)", ([d[0] for d in drafts],))
        conn.commit()
    except Exception as e:
        conn.rollback()
        return route_error(e)
    finally:
        conn.close()
    chat_note = ""
    try:                                   # ส่งบิลใบแรกเป็นรูปให้ลูกค้าทางแชท (หลังบันทึกสำเร็จ; ส่งไม่ได้ไม่กระทบบิล)
        with common.db() as conn2:
            c2 = conn2.cursor()
            sent, errs = common.send_bill_to_customer(c2, user, common.bill_dict(c2, bill_no), base_url=common.public_base(request.base_url))
        if sent:
            chat_note = f"ส่งบิลเป็นรูปให้ลูกค้าทางแชทแล้ว ({sent} ช่องทาง)"
        if errs:
            chat_note += (" · " if chat_note else "") + "ส่งแชทไม่สำเร็จ: " + "; ".join(errs)[:150]
    except Exception as e:
        print("send bill error:", e)
    content = Template(BILL_PRINT_TEMPLATE).render(
        chat_note=chat_note, lotto_title=lotto_name, draw_date=draw_clean, draw_date_raw=draw, bill_no=bill_no, timestamp=ts,
        customer_name=c_name, username=user, bill_items=bill_items, total_amt=total_amt,
        total_disc=total_disc, total_net=total_net, selected_target_raw=customer_info)
    return HTMLResponse(content)

# ================= Routes ระบบรายงาน & แดชบอร์ด & การตั้งค่า (ที่เคยหายไป) =================

@app.get("/results", response_class=HTMLResponse)
def results_page(user: str, draw: str, msg: str = None):
    try:
        conn = connect_db(); c = conn.cursor()
        c.execute("SELECT role FROM Users WHERE username=%s", (user,))
        role = c.fetchone()[0]
        if role != 'Admin': return RedirectResponse(url=f"/buy?user={_q(user)}&draw={_q(draw)}", status_code=status.HTTP_303_SEE_OTHER)
        draw_clean = draw.split("งวด ")[1].strip() if "งวด " in draw else draw
        
        c.execute("SELECT prize_1, bottom_2 FROM DrawResults WHERE draw_date = %s OR draw_date ILIKE %s", (draw_clean, f"%{draw_clean}%"))
        res = c.fetchone()
        prize_1 = str(res[0]).strip() if res and res[0] else ""
        bottom_2 = str(res[1]).strip() if res and res[1] else ""

        c.execute("SELECT raw_num, status FROM BlockedNumbers WHERE draw_date = %s OR draw_date ILIKE %s", (draw_clean, f"%{draw_clean}%"))
        half_pay_numbers = set([str(b_num).strip() for b_num, b_status in c.fetchall() if b_status != "ปิดรับ" and b_num])

        c.execute("SELECT SUM(amount), SUM(net) FROM Transactions WHERE (draw_date = %s OR draw_date ILIKE %s)", (draw_clean, f"%{draw_clean}%"))
        sales_res = c.fetchone()
        total_sales = float(sales_res[0] or 0) if sales_res and sales_res[0] else 0.0
        total_net = float(sales_res[1] or 0) if sales_res and sales_res[1] else 0.0

        winners, total_payout = [], 0.0
        c.execute("SELECT customer_name, username, num, type, amount, payout_rate FROM Transactions WHERE (draw_date = %s OR draw_date ILIKE %s)", (draw_clean, f"%{draw_clean}%"))
        for cname, uname, num, ttype, amt, rate in c.fetchall():
            amt_val, rate_val = float(amt or 0), float(rate or 0)
            clean_num, clean_type = str(num).strip(), str(ttype).strip()
            is_winner = False
            if clean_type == "3ตัวตรง" and prize_1 and clean_num == prize_1: is_winner = True
            elif clean_type == "3ตัวโต๊ด" and prize_1 and sorted(clean_num) == sorted(prize_1) and clean_num != prize_1: is_winner = True
            elif clean_type == "2ตัวบน" and prize_1 and len(prize_1) >= 2 and clean_num == prize_1[-2:]: is_winner = True
            elif clean_type == "2ตัวล่าง" and bottom_2 and clean_num == bottom_2: is_winner = True
            elif clean_type == "วิ่งบน" and prize_1 and clean_num in list(prize_1): is_winner = True
            elif clean_type == "วิ่งล่าง" and bottom_2 and clean_num in list(bottom_2): is_winner = True
            
            if is_winner:
                if clean_num in half_pay_numbers: rate_val = rate_val / 2.0
                payout = amt_val * rate_val
                winners.append((cname, uname, clean_num, clean_type, amt_val, rate_val, payout))
                total_payout += payout

        conn.close()
        close_t = get_current_campaign_close_time(draw_clean)
        content = Template(RESULTS_CONTENT).render(username=user, draw_date=draw, prize_1=prize_1, bottom_2=bottom_2, total_sales=total_sales, total_net=total_net, winners=winners, total_payout=total_payout)
        return Template(LAYOUT).render(username=user, role=role, draw_date=draw, content=content, current_close_time=close_t, msg=msg)
    except Exception as e: return route_error(e)

@app.post("/save-results")
def save_results(user: str = Form(...), draw: str = Form(...), prize_1: str = Form(...), bottom_2: str = Form(...)):
    draw_clean = draw.split("งวด ")[1].strip() if "งวด " in draw else draw
    try:
        conn = connect_db(); c = conn.cursor()
        c.execute("INSERT INTO DrawResults (draw_date, prize_1, bottom_2) VALUES (%s, %s, %s) ON CONFLICT (draw_date) DO UPDATE SET prize_1=EXCLUDED.prize_1, bottom_2=EXCLUDED.bottom_2", (draw_clean, prize_1.strip(), bottom_2.strip()))
        c.execute("UPDATE LotteryCampaigns SET result_timestamp = %s WHERE draw_date = %s OR draw_date ILIKE %s", (get_thai_time().strftime("%Y-%m-%d %H:%M:%S"), draw_clean, f"%{draw_clean}%"))
        conn.commit(); conn.close()
    except Exception as e: return route_error(e)
    return RedirectResponse(url=f"/results?user={_q(user)}&draw={_q(draw)}&msg=บันทึกผลรางวัลสำเร็จ เริ่มนับถอยหลังปิดงวดอัตโนมัติ 2 วัน", status_code=status.HTTP_303_SEE_OTHER)

@app.get("/reports", response_class=HTMLResponse)
def reports_page(user: str, draw: str):
    try:
        conn = connect_db(); c = conn.cursor()
        c.execute("SELECT role FROM Users WHERE username=%s", (user,))
        role = c.fetchone()[0]
        
        if role == 'Admin': c.execute("SELECT username, lotto_name, draw_date, SUM(amount), SUM(net) FROM Transactions GROUP BY username, lotto_name, draw_date")
        else: c.execute("SELECT username, lotto_name, draw_date, SUM(amount), SUM(net) FROM Transactions WHERE username = ANY(%s) GROUP BY username, lotto_name, draw_date", (common.get_subtree(c, user),))
        
        report_data, total_sys_sales, total_sys_net = {}, 0.0, 0.0
        for row in c.fetchall():
            u, l_name, d_date, amt, net = row
            amt, net = float(amt or 0), float(net or 0)
            l_display = f"{l_name if l_name else 'ไม่มีชื่อหวย'} (งวด {d_date})"
            if u not in report_data: report_data[u] = {'total_amt': 0.0, 'total_net': 0.0, 'breakdown': {}}
            report_data[u]['total_amt'] += amt
            report_data[u]['total_net'] += net
            total_sys_sales += amt; total_sys_net += net
            if l_display not in report_data[u]['breakdown']: report_data[u]['breakdown'][l_display] = 0.0
            report_data[u]['breakdown'][l_display] += amt

        conn.close()
        draw_clean = draw.split("งวด ")[1].strip() if "งวด " in draw else draw
        close_t = get_current_campaign_close_time(draw_clean)
        content = Template(REPORTS_CONTENT).render(rep_total_sales=total_sys_sales, rep_total_net=total_sys_net, report_data=report_data)
        return Template(LAYOUT).render(username=user, role=role, draw_date=draw, content=content, current_close_time=close_t)
    except Exception as e: return route_error(e)

@app.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(user: str, draw: str, start_date: str = None, end_date: str = None):
    try:
        conn = connect_db()
        c = conn.cursor()
        c.execute("SELECT role FROM Users WHERE username=%s", (user,))
        role = c.fetchone()[0]

        # ดึงข้อมูลทั้งหมดมาคัดกรองด้วย Python เพื่อป้องกัน Error รูปแบบวันที่ของข้อมูลเก่า
        if role == 'Admin':
            c.execute("SELECT username, COALESCE(lotto_name, 'ไม่ระบุประเภท'), timestamp, amount, net FROM Transactions WHERE timestamp IS NOT NULL")
        else:
            c.execute("SELECT username, COALESCE(lotto_name, 'ไม่ระบุประเภท'), timestamp, amount, net FROM Transactions WHERE timestamp IS NOT NULL AND username = ANY(%s)", (common.get_subtree(c, user),))
        
        rows = c.fetchall()
        conn.close()
        
        total_sales = 0.0
        total_net = 0.0
        user_sales_dict = {}
        lotto_sales_dict = {}

        # แปลงวันที่ที่เลือกจากหน้าเว็บเป็น datetime object
        start_dt = datetime.strptime(start_date, "%Y-%m-%d") if start_date else None
        end_dt = datetime.strptime(end_date, "%Y-%m-%d") if end_date else None
        if end_dt:
            end_dt = end_dt.replace(hour=23, minute=59, second=59) # ครอบคลุมถึงสิ้นวัน

        for r in rows:
            r_user, r_lotto, r_time, r_amt, r_net = r
            
            # ตรวจสอบและแปลงรูปแบบวันที่จากฐานข้อมูล (รองรับทั้งแบบเก่าและแบบใหม่)
            row_dt = None
            try:
                if "/" in r_time:
                    row_dt = datetime.strptime(r_time, "%d/%m/%Y %H:%M:%S")
                elif "-" in r_time:
                    row_dt = datetime.strptime(r_time[:19], "%Y-%m-%d %H:%M:%S")
            except:
                pass # ข้ามกรณีที่วันที่ผิดปกติจริงๆ
            
            # กรองวันที่ให้อยู่ในช่วงที่เลือก
            in_range = True
            if row_dt:
                if start_dt and row_dt < start_dt:
                    in_range = False
                if end_dt and row_dt > end_dt:
                    in_range = False
            else:
                # ถ้าหาวันที่ไม่เจอ แต่มีการกรองวันที่ ให้ถือว่าอยู่นอกเงื่อนไข
                if start_dt or end_dt:
                    in_range = False

            if in_range:
                amt = float(r_amt or 0)
                net = float(r_net or 0)
                
                total_sales += amt
                total_net += net
                
                user_sales_dict[r_user] = user_sales_dict.get(r_user, 0.0) + amt
                lotto_sales_dict[r_lotto] = lotto_sales_dict.get(r_lotto, 0.0) + amt

        # จัดเรียงจากยอดขายมากไปน้อย
        user_sales = sorted(user_sales_dict.items(), key=lambda x: x[1], reverse=True)
        lotto_sales = sorted(lotto_sales_dict.items(), key=lambda x: x[1], reverse=True)

        draw_clean = draw.split("งวด ")[1].strip() if "งวด " in draw else draw
        close_t = get_current_campaign_close_time(draw_clean)

        content = Template(DASHBOARD_CONTENT).render(
            username=user, draw_date=draw,
            start_date=start_date or "", end_date=end_date or "",
            total_sales=total_sales, total_net=total_net,
            user_sales=user_sales, lotto_sales=lotto_sales
        )
        return Template(LAYOUT).render(username=user, role=role, draw_date=draw, content=content, current_close_time=close_t)
    except Exception as e:
        return f"Dashboard Error: {str(e)}"

def _audit_view(user, draw, camp, buyer, num, path, title, admin_only):
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me:
                return RedirectResponse(url="/login", status_code=303)
            if admin_only and me["role"] != "Admin":
                return RedirectResponse(url=f"/buy?user={_q(user)}&draw={_q(draw)}", status_code=status.HTTP_303_SEE_OTHER)
            content = common.render_audit(c, me, path, {"user": user, "draw": draw}, title, camp=camp, buyer=buyer, num=num, draw=draw)
        return Template(LAYOUT).render(username=user, role=me["role"], draw_date=draw, content=content, current_close_time=None)
    except Exception as e: return route_error(e)

@app.get("/audit-all", response_class=HTMLResponse)
def audit_all_page(user: str, draw: str = "", camp: str = "", buyer: str = "", num: str = ""):
    return _audit_view(user, draw, camp, buyer, num, "/audit-all", "🔍 ตรวจสอบรายการซื้อทั้งหมด", True)

@app.get("/audit-discount", response_class=HTMLResponse)
def audit_discount_page(user: str, draw: str = "", camp: str = "", buyer: str = "", num: str = ""):
    return _audit_view(user, draw, camp, buyer, num, "/audit-discount", "🔍 ตรวจสอบส่วนลดลูกค้า / รายการซื้อ", False)

@app.get("/db-inspector", response_class=HTMLResponse)
def db_inspector_page(user: str, draw: str, table_name: str = None):
    try:
        conn = connect_db(); c = conn.cursor()
        c.execute("SELECT role FROM Users WHERE username=%s", (user,))
        role = c.fetchone()[0]
        if role != 'Admin': return RedirectResponse(url=f"/buy?user={_q(user)}&draw={_q(draw)}", status_code=status.HTTP_303_SEE_OTHER)
        c.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename;")
        tables = [row[0] for row in c.fetchall()]
        rows, columns = [], []
        selected_table = table_name if table_name in tables else (tables[0] if tables else None)
        if selected_table:
            c.execute(f"SELECT * FROM {selected_table} ORDER BY 1 DESC LIMIT 100;")
            rows = c.fetchall()
            columns = [desc[0] for desc in c.description]
        conn.close()
        draw_clean = draw.split("งวด ")[1].strip() if "งวด " in draw else draw
        close_t = get_current_campaign_close_time(draw_clean)
        content = Template(DB_INSPECTOR_TEMPLATE).render(tables=tables, selected_table=selected_table, columns=columns, rows=rows, draw_date=draw, username=user)
        return Template(LAYOUT).render(username=user, role=role, draw_date=draw, content=content, current_close_time=close_t)
    except Exception as e: return route_error(e)

@app.get("/customers", response_class=HTMLResponse)
def customers_page(user: str, draw: str, msg: str = None, error: str = None, edit_id: int = None):
    try:
        conn = connect_db(); c = conn.cursor()
        c.execute("SELECT role FROM Users WHERE username=%s", (user,))
        role = c.fetchone()[0]
        c.execute("SELECT id, name, disc_total, pay_3d, pay_3tod, pay_2d, pay_run_top, pay_run_bot, disc_run, disc_3d, disc_2d FROM Customers WHERE owner_username=%s", (user,))
        custs_list = c.fetchall()
        edit_customer = None
        if edit_id:
            c.execute("SELECT id, name, disc_total, pay_3d, pay_3tod, pay_2d, pay_run_top, pay_run_bot, disc_run, disc_3d, disc_2d FROM Customers WHERE id=%s AND LOWER(owner_username)=LOWER(%s)", (edit_id, user))
            edit_customer = c.fetchone()
        conn.close()
        draw_clean = draw.split("งวด ")[1].strip() if "งวด " in draw else draw
        close_t = get_current_campaign_close_time(draw_clean)
        content = Template(CUSTOMER_CONTENT).render(username=user, draw_date=draw, customers_list=custs_list, edit_customer=edit_customer)
        return Template(LAYOUT).render(username=user, role=role, draw_date=draw, content=content, msg=msg, error=error, current_close_time=close_t)
    except Exception as e: return route_error(e)

@app.post("/save-customer")
def save_customer(user: str = Form(...), draw: str = Form(...), name: str = Form(...), disc_total: float = Form(0),
                  disc_3d: float = Form(0), disc_2d: float = Form(0), disc_run: float = Form(0), pay_3d: float = Form(500), pay_3tod: float = Form(100), pay_2d: float = Form(70),
                  pay_run_top: float = Form(3), pay_run_bot: float = Form(4)):
    name = name.strip()[:100]
    v = common.clean_rates(dict(disc_total=disc_total, disc_3d=disc_3d, disc_2d=disc_2d, disc_run=disc_run, pay_3d=pay_3d, pay_3tod=pay_3tod,
                                pay_2d=pay_2d, pay_run_top=pay_run_top, pay_run_bot=pay_run_bot))
    if not name:
        return RedirectResponse(url="/customers?" + urlencode({"user": user, "draw": draw, "error": "กรุณาระบุชื่อลูกค้า"}), status_code=303)
    try:
        conn = connect_db(); c = conn.cursor()
        over = common.check_rates_within(c, common.get_user(c, user), v)
        if over:
            conn.close()
            return RedirectResponse(url="/customers?" + urlencode({"user": user, "draw": draw, "error": over}), status_code=303)
        c.execute("INSERT INTO Customers (name, owner_username, discount_type, disc_total, disc_3d, disc_2d, disc_run, pay_3d, pay_3tod, pay_2d, pay_run_top, pay_run_bot) "
                  "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                  (name, user, 1, v["disc_total"], v["disc_3d"], v["disc_2d"], v["disc_run"], v["pay_3d"], v["pay_3tod"], v["pay_2d"], v["pay_run_top"], v["pay_run_bot"]))
        conn.commit(); conn.close()
        return RedirectResponse(url="/customers?" + urlencode({"user": user, "draw": draw, "msg": "เพิ่มลูกค้าสำเร็จ"}), status_code=303)
    except Exception as e:
        return route_error(e)

@app.post("/update-customer")
def update_customer(user: str = Form(...), draw: str = Form(...), customer_id: int = Form(...), name: str = Form(...),
                    disc_total: float = Form(0), disc_3d: float = Form(0), disc_2d: float = Form(0),
                    disc_run: float = Form(0), pay_3d: float = Form(500),
                    pay_3tod: float = Form(100), pay_2d: float = Form(70), pay_run_top: float = Form(3), pay_run_bot: float = Form(4)):
    name = name.strip()[:100]
    v = common.clean_rates(dict(disc_total=disc_total, disc_3d=disc_3d, disc_2d=disc_2d, disc_run=disc_run, pay_3d=pay_3d, pay_3tod=pay_3tod,
                                pay_2d=pay_2d, pay_run_top=pay_run_top, pay_run_bot=pay_run_bot))
    conn = connect_db()
    try:
        c = conn.cursor()
        me = common.get_user(c, user)
        if not name:
            return RedirectResponse(url="/customers?" + urlencode({"user": user, "draw": draw, "error": "กรุณาระบุชื่อลูกค้า"}), status_code=303)
        over = common.check_rates_within(c, me, v)
        if over:
            return RedirectResponse(url="/customers?" + urlencode({"user": user, "draw": draw, "edit_id": customer_id, "error": over}), status_code=303)
        c.execute("UPDATE Customers SET name=%s, disc_total=%s, disc_3d=%s, disc_2d=%s, disc_run=%s, pay_3d=%s, pay_3tod=%s, pay_2d=%s, pay_run_top=%s, pay_run_bot=%s "
                  "WHERE id=%s AND LOWER(owner_username)=LOWER(%s)",
                  (name, v["disc_total"], v["disc_3d"], v["disc_2d"], v["disc_run"], v["pay_3d"], v["pay_3tod"], v["pay_2d"], v["pay_run_top"], v["pay_run_bot"],
                   customer_id, user))
        if c.rowcount == 0:
            conn.rollback()
            return RedirectResponse(url="/customers?" + urlencode({"user": user, "draw": draw, "error": "ไม่พบลูกค้า หรือคุณไม่มีสิทธิ์แก้ไขรายนี้"}), status_code=303)
        conn.commit()
    except Exception as e:
        conn.rollback()
        return route_error(e)
    finally:
        conn.close()
    return RedirectResponse(url="/customers?" + urlencode({"user": user, "draw": draw, "msg": "แก้ไขสำเร็จ"}), status_code=303)

@app.get("/users", response_class=HTMLResponse)
def users_page(user: str, draw: str, msg: str = None, error: str = None):
    try:
        conn = connect_db(); c = conn.cursor()
        c.execute("SELECT role FROM Users WHERE username=%s", (user,))
        role = c.fetchone()[0]
        kids = [r[0] for r in common.direct_children(c, common.get_user(c, user))]
        c.execute("SELECT id, username, role, parent_user, password, disc_total, disc_3d, disc_2d, pay_3d, pay_3tod, pay_2d, disc_run, pay_run_top, pay_run_bot FROM Users WHERE id = ANY(%s) ORDER BY id", (kids,))
        users_list = c.fetchall(); conn.close()
        draw_clean = draw.split("งวด ")[1].strip() if "งวด " in draw else draw
        close_t = get_current_campaign_close_time(draw_clean)
        content = Template(USERS_CONTENT).render(username=user, role=role, draw_date=draw, users_list=users_list)
        return Template(LAYOUT).render(username=user, role=role, draw_date=draw, content=content, msg=msg, error=error, current_close_time=close_t)
    except Exception as e: return route_error(e)

@app.post("/save-user-level")
def save_user_level(user: str = Form(...), draw: str = Form(...), new_username: str = Form(...), new_password: str = Form(...),
                    new_role: str = Form(...), disc_total: float = Form(0), disc_3d: float = Form(0), disc_2d: float = Form(0), disc_run: float = Form(0), pay_3d: float = Form(500),
                    pay_3tod: float = Form(100), pay_2d: float = Form(70), pay_run_top: float = Form(3), pay_run_bot: float = Form(4)):
    def back(**kw):
        return RedirectResponse(url="/users?" + urlencode({"user": user, "draw": draw, **kw}), status_code=303)
    new_username = new_username.strip()
    v = common.clean_rates(dict(disc_total=disc_total, disc_3d=disc_3d, disc_2d=disc_2d, disc_run=disc_run, pay_3d=pay_3d, pay_3tod=pay_3tod,
                                pay_2d=pay_2d, pay_run_top=pay_run_top, pay_run_bot=pay_run_bot))
    conn = connect_db()
    try:
        c = conn.cursor()
        me = common.get_user(c, user)
        # กันการยกระดับสิทธิ์: สร้างได้เฉพาะระดับที่ต่ำกว่าตัวเอง
        if not me or new_role not in common.CREATABLE_ROLES.get(me["role"], []):
            return back(error="คุณไม่มีสิทธิ์สร้างผู้ใช้ระดับนี้")
        if not re.fullmatch(r"[A-Za-z0-9_.\-]{3,50}", new_username):
            return back(error="Username ใช้ได้เฉพาะ a-z A-Z 0-9 _ . - ความยาว 3-50 ตัว")
        if len(new_password) < 6:
            return back(error="รหัสผ่านต้องมีอย่างน้อย 6 ตัว")
        over = common.check_rates_within(c, me, v)
        if over:
            return back(error=over)
        c.execute("SELECT 1 FROM Users WHERE LOWER(username)=LOWER(%s)", (new_username,))
        if c.fetchone():
            return back(error="มี Username นี้อยู่แล้ว")
        c.execute("INSERT INTO Users (username, password, role, parent_user, disc_total, disc_3d, disc_2d, disc_run, pay_3d, pay_3tod, pay_2d, pay_run_top, pay_run_bot) "
                  "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                  (new_username, common.store_password(new_password), new_role, user, v["disc_total"], v["disc_3d"], v["disc_2d"], v["disc_run"],
                   v["pay_3d"], v["pay_3tod"], v["pay_2d"], v["pay_run_top"], v["pay_run_bot"]))
        conn.commit()
    except Exception as e:
        conn.rollback()
        return route_error(e)
    finally:
        conn.close()
    return back(msg="สร้างสมาชิกใหม่สำเร็จ")

@app.get("/password", response_class=HTMLResponse)
def password_page(user: str, draw: str, msg: str = None, error: str = None):
    try:
        conn = connect_db(); c = conn.cursor()
        c.execute("SELECT role FROM Users WHERE username=%s", (user,))
        role = c.fetchone()[0]; conn.close()
        draw_clean = draw.split("งวด ")[1].strip() if "งวด " in draw else draw
        close_t = get_current_campaign_close_time(draw_clean)
        content = Template(PASSWORD_TEMPLATE).render(username=user, draw_date=draw)
        return Template(LAYOUT).render(username=user, role=role, draw_date=draw, content=content, msg=msg, error=error, current_close_time=close_t)
    except Exception as e: return route_error(e)

@app.post("/update-password")
def update_password(user: str = Form(...), draw: str = Form(...), old_password: str = Form(...), new_password: str = Form(...), confirm_password: str = Form(...)):
    def back(**kw):
        return RedirectResponse(url="/password?" + urlencode({"user": user, "draw": draw, **kw}), status_code=303)
    if new_password != confirm_password:
        return back(error="รหัสผ่านไม่ตรงกัน!")
    if len(new_password) < 6:
        return back(error="รหัสผ่านต้องมีอย่างน้อย 6 ตัว")
    conn = connect_db()
    try:
        c = conn.cursor()
        c.execute("SELECT password FROM Users WHERE username=%s", (user,))
        row = c.fetchone()
        if not row or not common.verify_password(row[0], old_password):
            return back(error="รหัสผ่านเดิมไม่ถูกต้อง")
        c.execute("UPDATE Users SET password=%s WHERE username=%s", (common.store_password(new_password), user))
        conn.commit()
    except Exception as e:
        conn.rollback()
        return route_error(e)
    finally:
        conn.close()
    return back(msg="เปลี่ยนรหัสผ่านสำเร็จ!")

# ================= หน้าจอจัดการเรตลูกค้าแยกตามหวย (ระบบหลัก) =================
CUSTOMER_RATES_TEMPLATE = """
<!DOCTYPE html>
<html lang="th">
<head>
    <meta charset="UTF-8">
    <title>กำหนดเรตอัตราจ่ายและส่วนลดตามหวย</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
</head>
<body class="bg-light">
    <div class="container my-4">
        <div class="d-flex justify-content-between align-items-center mb-4">
            <h2>⚙️ กำหนดเรตอัตราจ่าย & ส่วนลด (แยกรายลูกค้า / แยกรายหวย)</h2>
            <a href="/campaigns?user={{ username }}" class="btn btn-secondary">กลับหน้าหลัก</a>
        </div>

        {% if error %}
        <div class="alert alert-danger fw-bold">⚠️ {{ error }}</div>
        {% endif %}
        {% if msg %}
        <div class="alert alert-success">{{ msg }}</div>
        {% endif %}

        <div class="card shadow p-4 mb-4">
            <form method="POST" action="/save-customer-lotto-rate">
                <input type="hidden" name="username" value="{{ username }}">
                <div class="row g-3">
                    <div class="col-md-4">
                        <label class="form-label fw-bold">1. เลือกลูกค้า / สายงาน:</label>
                        <select name="customer_id" class="form-select" required>
                            <option value="">-- เลือกลูกค้า / สายงาน --</option>
                            {% for t in targets %}
                            <option value="{{ t.key }}">{{ t.label }}</option>
                            {% endfor %}
                        </select>
                    </div>
                    <div class="col-md-4">
                        <label class="form-label fw-bold">2. เลือกประเภทหวย:</label>
                        <select name="lotto_name" class="form-select" required>
                            <option value="">-- เลือกลอตเตอรี่ / หวย --</option>
                            {% for lotto in lotto_list %}
                            <option value="{{ lotto }}">{{ lotto }}</option>
                            {% endfor %}
                        </select>
                    </div>
                    <div class="col-md-4 d-flex align-items-end">
                        <button type="submit" class="btn btn-primary w-100 fw-bold">💾 บันทึก / อัปเดตเรต</button>
                    </div>
                </div>

                <hr class="my-4">

                <h5 class="fw-bold mb-3 text-primary">💰 กำหนดอัตราจ่าย (Pay Rate)</h5>
                <div class="row g-3 mb-3">
                    <div class="col-md-3"><label class="form-label small">3 ตัวตรง:</label><input type="number" step="any" name="pay_3d" class="form-control" value="500"></div>
                    <div class="col-md-3"><label class="form-label small">3 ตัวโต๊ด:</label><input type="number" step="any" name="pay_3tod" class="form-control" value="100"></div>
                    <div class="col-md-3"><label class="form-label small">2 ตัว (บน/ล่าง):</label><input type="number" step="any" name="pay_2d" class="form-control" value="70"></div>
                    <div class="col-md-3"><label class="form-label small">วิ่งบน:</label><input type="number" step="any" name="pay_run_top" class="form-control" value="3.2"></div>
                    <div class="col-md-3"><label class="form-label small text-danger fw-bold">วิ่งล่าง:</label><input type="number" step="any" name="pay_run_bot" class="form-control" value="4.2"></div>
                </div>

                <h5 class="fw-bold mb-3 text-success">📉 กำหนดส่วนลด (%)</h5>
                <div class="row g-3">
                    <div class="col-md-4"><label class="form-label small">ส่วนลด 3 ตัว (%):</label><input type="number" step="any" name="disc_3d" class="form-control" value="0"></div>
                    <div class="col-md-4"><label class="form-label small">ส่วนลด 2 ตัว (%):</label><input type="number" step="any" name="disc_2d" class="form-control" value="0"></div>
                    <div class="col-md-4"><label class="form-label small">ส่วนลดวิ่ง (%):</label><input type="number" step="any" name="disc_run" class="form-control" value="0"></div>
                    <div class="col-md-4"><label class="form-label small">ส่วนลดรวมทุกประเภท (%):</label><input type="number" step="any" name="disc_total" class="form-control" value="0"></div>
                </div>
            </form>
        </div>
    </div>
</body>
</html>
"""

@app.get("/customer-rates-page", response_class=HTMLResponse)
def customer_rates_page(user: str, msg: str = None, error: str = None):
    targets, lotto_list = [], []
    try:
        conn = connect_db()
        c = conn.cursor()
        me = common.get_user(c, user)
        if me:
            targets = common.get_rate_targets(c, me)      # ลูกค้าที่ตัวเองสร้าง + ผู้ใช้ที่ตัวเองเป็น upline โดยตรง
        c.execute("SELECT DISTINCT lotto_name FROM LotteryCampaigns WHERE lotto_name IS NOT NULL ORDER BY lotto_name")
        lotto_list = [common.clean_name(row[0]) for row in c.fetchall()]
        conn.close()
    except Exception as e:
        print("Load Customer Rates Error:", e)
    return Template(CUSTOMER_RATES_TEMPLATE).render(username=user, targets=targets, lotto_list=lotto_list, msg=msg, error=error)

@app.post("/save-customer-lotto-rate")
def save_customer_lotto_rate(
    username: str = Form(...), customer_id: str = Form(...), lotto_name: str = Form(...),
    pay_3d: float = Form(500), pay_3tod: float = Form(100), pay_2d: float = Form(70),
    pay_run_top: float = Form(3.2), pay_run_bot: float = Form(4.2),
    disc_3d: float = Form(0), disc_2d: float = Form(0), disc_run: float = Form(0), disc_total: float = Form(0)
):
    v = common.clean_rates(dict(pay_3d=pay_3d, pay_3tod=pay_3tod, pay_2d=pay_2d, pay_run_top=pay_run_top,
                                pay_run_bot=pay_run_bot, disc_3d=disc_3d, disc_2d=disc_2d,
                                disc_run=disc_run, disc_total=disc_total))
    lotto_name = common.clean_name(lotto_name)
    cols = ", ".join(common.RATE_KEYS)
    conn = connect_db()
    msg = err = None
    try:
        c = conn.cursor()
        me = common.get_user(c, username)
        try:
            t_type, t_id = common.parse_target(customer_id)
        except ValueError:
            t_type = t_id = None
        if not me or not lotto_name or not common.can_set_rates_for(c, me, t_type, t_id):
            err = "ตั้งเรตได้เฉพาะลูกค้าที่คุณสร้างและผู้ใช้ที่คุณเป็น upline โดยตรง (ตั้งให้ตัวเองไม่ได้)"
        else:
            err = common.check_rates_within(c, me, v, lotto_name)
        if not err:
            key = common.target_key(t_type, t_id)
            c.execute("DELETE FROM CustomerLottoRates WHERE target_id=%s AND lotto_name=%s", (key, lotto_name))
            c.execute(f"INSERT INTO CustomerLottoRates (customer_id, target_type, target_id, lotto_name, {cols}) "
                      f"VALUES (%s,%s,%s,%s,{', '.join(['%s'] * len(common.RATE_KEYS))})",
                      (t_id if t_type == "Customer" else None, t_type, key, lotto_name, *[v[k] for k in common.RATE_KEYS]))
            conn.commit()
            msg = "บันทึกเรตอัตราจ่ายและส่วนลดสำเร็จ!"
    except Exception as e:
        conn.rollback()
        print("save_customer_lotto_rate error:", e)
        err = "บันทึกไม่สำเร็จ กรุณาลองใหม่"
    finally:
        conn.close()
    q = {"user": username}
    if msg: q["msg"] = msg
    if err: q["error"] = err
    return RedirectResponse(url="/customer-rates-page?" + urlencode(q), status_code=303)



@app.get("/live-sales", response_class=HTMLResponse)
def live_sales_page(user: str, draw: str = "ยอดขายสด"):
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me:
                return RedirectResponse(url="/login", status_code=303)
            inner = common.render_live_sales(c, "/live-sales-data")
        content = Template("<div class='container-fluid'><h3 class='fw-bold text-primary mb-3'>📈 ยอดขายเรียลไทม์</h3>{{ inner|safe }}</div>").render(inner=inner)
        return Template(LAYOUT).render(username=user, role=me["role"], draw_date=draw, content=content, current_close_time=None)
    except Exception as e: return route_error(e)


@app.get("/live-sales-data")
def live_sales_data_api(user: str, node: str = "", f: str = ""):
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me:
                return JSONResponse({"error": "forbidden"}, status_code=403)
            data = common.live_sales_data(c, me["username"], node or user, f)
        return JSONResponse(data)
    except Exception as e:
        print("live_sales_data error:", e)
        return JSONResponse({"error": "server"}, status_code=500)


@app.get("/risk-control", response_class=HTMLResponse)
def risk_control_page(user: str, draw: str = "ควบคุมความเสี่ยง"):
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me:
                return RedirectResponse(url="/login", status_code=303)
            note = "แสดงยอดทั้งระบบ" if me["role"] == "Admin" else "แสดงเฉพาะยอดของคุณและสายงานใต้คุณ"
            inner = common.render_risk(c, "/risk-data", note)
        content = Template("<div class='container-fluid'><h3 class='fw-bold text-danger mb-3'>🛡️ ควบคุมความเสี่ยง (เรียลไทม์)</h3>{{ inner|safe }}</div>").render(inner=inner)
        return Template(LAYOUT).render(username=user, role=me["role"], draw_date=draw, content=content, current_close_time=None)
    except Exception as e: return route_error(e)


@app.get("/risk-data")
def risk_data_api(user: str, f: str = "", all: int = 0):
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me:
                return JSONResponse({"error": "forbidden"}, status_code=403)
            data = common.risk_data(c, me["username"], f, bool(all))
        return JSONResponse(data)
    except Exception as e:
        print("risk_data error:", e)
        return JSONResponse({"error": "server"}, status_code=500)


@app.get("/cancel-bills", response_class=HTMLResponse)
def cancel_bills_page(user: str, draw: str, msg: str = None, error: str = None):
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me:
                return RedirectResponse(url="/login", status_code=303)
            ln, dc = split_draw(draw)
            camp = common._camp_of_tx(c, dc or draw, ln)
            if not camp:
                return RedirectResponse(url="/campaigns?" + urlencode({"user": user, "error": "ไม่พบงวดหวยนี้"}), status_code=303)
            inner = common.render_cancel_bills(c, me, camp, "/cancel-bill", {"user": user, "draw": draw}, log_url="/action-log?" + urlencode({"user": user, "draw": draw}))
        back = Template("<div class='mb-2'><a class='btn btn-primary btn-sm fw-bold' href='/buy?user={{ u|urlencode }}&draw={{ d|urlencode }}'>⬅️ กลับหน้าบันทึกโพย</a></div>{{ inner|safe }}").render(u=user, d=draw, inner=inner)
        return Template(LAYOUT).render(username=user, role=me["role"], draw_date=draw, content=back, msg=msg, error=error, current_close_time=None)
    except Exception as e: return route_error(e)


def _log_flt(request):
    p = request.query_params
    return {"d1": p.get("d1", ""), "d2": p.get("d2", ""), "user": p.get("user_f", ""), "action": p.get("action", ""), "q": p.get("q", "")}


@app.get("/action-log", response_class=HTMLResponse)
def action_log_page(request: Request, user: str, draw: str = "รายงานการกระทำ"):
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me:
                return RedirectResponse(url="/login", status_code=303)
            base = urlencode({"user": user, "draw": draw})
            inner = common.render_action_log(c, me, "/action-log", {"user": user, "draw": draw}, _log_flt(request),
                                             "/action-log/export?" + base, "/buy?" + base)
        return Template(LAYOUT).render(username=user, role=me["role"], draw_date=draw, content=inner, msg=None, error=None, current_close_time=None)
    except Exception as e: return route_error(e)


@app.get("/action-log/export")
def action_log_export(request: Request, user: str):
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me:
                return RedirectResponse(url="/login", status_code=303)
            data = common.action_log_csv(c, me, _log_flt(request))
        fn = "action_log_" + common.get_thai_time().strftime("%Y%m%d_%H%M") + ".csv"
        return Response(content=data, media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{fn}"'})
    except Exception as e: return route_error(e)


@app.post("/cancel-bill")
def cancel_bill_post(user: str = Form(...), draw: str = Form(...), bill_no: str = Form(...), reason: str = Form("")):
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me:
                return RedirectResponse(url="/login", status_code=303)
            ok, text = common.cancel_bill(c, me, bill_no, reason)
        q = {"user": user, "draw": draw, ("msg" if ok else "error"): text}
        return RedirectResponse(url="/cancel-bills?" + urlencode(q), status_code=303)
    except Exception as e: return route_error(e)


@app.get("/credits", response_class=HTMLResponse)
def credits_page(user: str, draw: str = "ระบบเครดิต", msg: str = None, error: str = None):
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me:
                return RedirectResponse(url="/login", status_code=303)
            inner = common.render_credits(c, me, "/credit-action", {"user": user, "draw": draw})
        return Template(LAYOUT).render(username=user, role=me["role"], draw_date=draw, content=inner, msg=msg, error=error, current_close_time=None)
    except Exception as e: return route_error(e)


@app.post("/credit-action")
def credit_action(user: str = Form(...), draw: str = Form("ระบบเครดิต"), target: str = Form(...), op: str = Form(...),
                  amount: float = Form(0), note: str = Form("")):
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me:
                return RedirectResponse(url="/login", status_code=303)
            ok, text = common.credit_adjust(c, me, target, op, amount, note)
        return RedirectResponse(url="/credits?" + urlencode({"user": user, "draw": draw, ("msg" if ok else "error"): text}), status_code=303)
    except Exception as e: return route_error(e)


@app.get("/backup", response_class=HTMLResponse)
def backup_page(user: str, draw: str = "สำรองข้อมูล", msg: str = None, error: str = None):
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me:
                return RedirectResponse(url="/login", status_code=303)
            inner = common.render_backup(c, me, "/backup/download", "/backup/import?" + urlencode({"user": user}), {"user": user, "draw": draw})
        return Template(LAYOUT).render(username=user, role=me["role"], draw_date=draw, content=inner, msg=msg, error=error, current_close_time=None)
    except Exception as e: return route_error(e)


@app.get("/backup/download")
def backup_dl(request: Request, user: str, fmt: str = "xlsx"):
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            res = common.backup_download(c, me, fmt, request.query_params.getlist("t")) if me else None
        if not res:
            return RedirectResponse(url="/login", status_code=303)
        data, name, mime = res
        return Response(data, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{name}"'})
    except ImportError:
        return PlainTextResponse("ส่งออก Excel ต้องติดตั้ง openpyxl (เพิ่มใน requirements.txt) — หรือเลือกส่งออกเป็น CSV/JSON", status_code=500)
    except Exception as e: return route_error(e)


@app.post("/backup/import")
async def backup_import(request: Request):
    user = request.query_params.get("user", "")
    draw = "สำรองข้อมูล"
    try:
        form = await request.form()
        f = form.get("file")
        data = await f.read() if f is not None and hasattr(f, "read") else b""
        if form.get("confirm", "").strip() != "ยืนยัน":
            q = {"user": user, "draw": draw, "error": "ต้องพิมพ์คำว่า ยืนยัน เพื่อนำเข้า"}
        elif not data or len(data) > 40_000_000:
            q = {"user": user, "draw": draw, "error": "ไม่พบไฟล์ หรือไฟล์ใหญ่เกิน 40MB"}
        else:
            with common.db() as conn:
                c = conn.cursor()
                me = common.get_user(c, user)
                if not me or me["role"] != "Admin":
                    return RedirectResponse(url="/login", status_code=303)
                parsed = common.parse_backup_file(getattr(f, "filename", ""), data)
                ok, text, rep = common.import_backup(c, me, parsed, "replace" if form.get("mode") == "replace" else "merge")
                if ok:
                    text += " · " + ", ".join(f"{t}: {n_ok}/{n_all}" for t, n_all, n_ok in rep)[:300]
            q = {"user": user, "draw": draw, ("msg" if ok else "error"): text}
        return RedirectResponse(url="/backup?" + urlencode(q), status_code=303)
    except ValueError as e:
        return RedirectResponse(url="/backup?" + urlencode({"user": user, "draw": draw, "error": str(e)[:200]}), status_code=303)
    except Exception as e:
        print("backup import error:", e)
        return RedirectResponse(url="/backup?" + urlencode({"user": user, "draw": draw, "error": "นำเข้าไม่สำเร็จ (ย้อนกลับทั้งหมดแล้ว): " + str(e)[:150]}), status_code=303)


_DEALER_URLS = {"plan": "/dealer/plan", "forward": "/dealer/forward", "enable": "/dealer/enable", "summary": "/dealer/summary", "send": "/dealer/send", "block": "/dealer/block", "keyin": "/dealer/keyin", "import": "/import-extract"}


@app.get("/dealer", response_class=HTMLResponse)
def dealer_page(request: Request, user: str, draw: str = "เจ้ามือรายย่อย", msg: str = None, error: str = None):
    try:
        q = dict(request.query_params)
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me:
                return RedirectResponse(url="/login", status_code=303)
            inner = common.render_dealer(c, me, "/dealer", {"user": user, "draw": draw}, "&" + urlencode({"user": user, "draw": draw}), q, _DEALER_URLS)
        return Template(LAYOUT).render(username=user, role=me["role"], draw_date=draw, content=inner, msg=msg, error=error, current_close_time=None)
    except Exception as e: return route_error(e)


@app.get("/dealer/summary", response_class=HTMLResponse)
def dealer_summary(request: Request, user: str):
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me:
                return RedirectResponse(url="/login", status_code=303)
            return HTMLResponse(common.render_dealer_summary(c, me, dict(request.query_params)))
    except Exception as e: return route_error(e)


async def _dealer_post(request: Request, fn):
    form = await request.form()
    user, draw = str(form.get("user", "")), str(form.get("draw", "เจ้ามือรายย่อย"))
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me:
                return RedirectResponse(url="/login", status_code=303)
            ok, text = fn(c, me, form)
        q = {"user": user, "draw": draw, ("msg" if ok else "error"): text}
        if form.get("c"):
            q["c"] = str(form.get("c"))
        return RedirectResponse(url="/dealer?" + urlencode(q), status_code=303)
    except Exception as e: return route_error(e)


@app.post("/dealer/plan")
async def dealer_plan(request: Request):
    return await _dealer_post(request, common.dealer_plan_apply)


@app.post("/dealer/forward")
async def dealer_forward_route(request: Request):
    return await _dealer_post(request, common.dealer_forward)


@app.post("/dealer/enable")
async def dealer_enable_route(request: Request):
    return await _dealer_post(request, common.dealer_enable)


@app.post("/dealer/keyin")
async def dealer_keyin_route(request: Request):
    return await _dealer_post(request, common.dealer_keyin)


@app.post("/dealer/block")
async def dealer_block_route(request: Request):
    return await _dealer_post(request, common.dealer_block_apply)


@app.post("/dealer/send")
async def dealer_send_route(request: Request):
    return await _dealer_post(request, common.dealer_send)


@app.get("/mail-settings", response_class=HTMLResponse)
def mail_settings_page(user: str, draw: str = "ตั้งค่าอีเมล", msg: str = None, error: str = None):
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me:
                return RedirectResponse(url="/login", status_code=303)
            inner = common.render_mail_settings(c, me, "/mail-settings/save", {"user": user, "draw": draw})
        return Template(LAYOUT).render(username=user, role=me["role"], draw_date=draw, content=inner, msg=msg, error=error, current_close_time=None)
    except Exception as e: return route_error(e)


@app.post("/mail-settings/save")
async def mail_settings_save(request: Request):
    form = await request.form()
    user, draw = str(form.get("user", "")), str(form.get("draw", "ตั้งค่าอีเมล"))
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me:
                return RedirectResponse(url="/login", status_code=303)
            ok, text = common.mail_settings_apply(c, me, form)
        return RedirectResponse(url="/mail-settings?" + urlencode({"user": user, "draw": draw, ("msg" if ok else "error"): text}), status_code=303)
    except Exception as e: return route_error(e)


@app.get("/accounts", response_class=HTMLResponse)
def accounts_page(request: Request, user: str, draw: str = "บัญชี", cp: str = None, msg: str = None, error: str = None):
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me:
                return RedirectResponse(url="/login", status_code=303)
            inner = common.render_accounts(c, me, "/accounts", "/accounts/action", {"user": user, "draw": draw}, cp=cp,
                                           qs="&" + urlencode({"user": user, "draw": draw}), flt=dict(request.query_params))
        return Template(LAYOUT).render(username=user, role=me["role"], draw_date=draw, content=inner, msg=msg, error=error, current_close_time=None)
    except Exception as e: return route_error(e)


@app.get("/accounts/export")
def accounts_export(user: str):
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me:
                return RedirectResponse(url="/login", status_code=303)
            data = common.account_export_csv(c, me)
        fn = "accounts_" + common.get_thai_time().strftime("%Y%m%d_%H%M") + ".csv"
        return Response(content=data, media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{fn}"'})
    except Exception as e: return route_error(e)


@app.post("/accounts/action")
async def accounts_action(request: Request):
    form = await request.form()
    user, draw = str(form.get("user", "")), str(form.get("draw", "บัญชี"))
    cp = str(form.get("cp") or "")
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me:
                return RedirectResponse(url="/login", status_code=303)
            op = form.get("op")
            if op == "void":
                try:
                    ok, text = common.account_void(c, me, int(form.get("pay_id")), str(form.get("reason", "")))
                except (TypeError, ValueError):
                    ok, text = False, "ข้อมูลไม่ถูกต้อง"
            elif op in ("clear", "clear_draw", "bulk"):
                ok, text = common.account_clear(c, me, form)
            else:
                ok, text = common.account_pay(c, me, form)
        q = {"user": user, "draw": draw, ("msg" if ok else "error"): text}
        if cp:
            q["cp"] = cp
        return RedirectResponse(url="/accounts?" + urlencode(q), status_code=303)
    except Exception as e: return route_error(e)


@app.get("/integrations", response_class=HTMLResponse)
def integrations_page(request: Request, user: str, draw: str = "เชื่อมต่อแชท", msg: str = None, error: str = None):
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me:
                return RedirectResponse(url="/login", status_code=303)
            if me["role"] not in common.MANAGER_ROLES:
                return RedirectResponse(url="/campaigns?" + urlencode({"user": user, "error": "เมนูนี้สำหรับผู้จัดการขึ้นไป"}), status_code=303)
            inner = common.render_integrations(c, me, common.public_base(request.base_url), "/integrations/save", {"user": user, "draw": draw})
        return Template(LAYOUT).render(username=user, role=me["role"], draw_date=draw, content=inner, msg=msg, error=error, current_close_time=None)
    except Exception as e: return route_error(e)


@app.post("/integrations/save")
async def integrations_save_route(request: Request):
    form = await request.form()
    user, draw = str(form.get("user", "")), str(form.get("draw", "เชื่อมต่อแชท"))
    try:
        with common.db() as conn:
            c = conn.cursor()
            me = common.get_user(c, user)
            if not me or me["role"] not in common.MANAGER_ROLES:
                return RedirectResponse(url="/login", status_code=303)
            ok, note = common.integrations_save(c, me, common.public_base(request.base_url), str(form.get("channel", "")), form)
        return RedirectResponse(url="/integrations?" + urlencode({"user": user, "draw": draw, ("msg" if ok else "error"): note}), status_code=303)
    except Exception as e: return route_error(e)


def _hdrs(request):
    return {k.lower(): v for k, v in request.headers.items()}


@app.post("/webhook/{channel}/{key}")
async def webhook_in(channel: str, key: str, request: Request):
    body = await request.body()
    st = await run_in_threadpool(common.process_webhook, channel, key, body, _hdrs(request))
    return JSONResponse({"ok": st == 200}, status_code=st)


@app.get("/webhook/messenger/{key}")
def webhook_messenger_verify(key: str, request: Request):
    q = request.query_params
    with common.db() as conn:
        ch = common.chan_by_key(conn.cursor(), "messenger", key)
    vt = (ch or {}).get("cfg", {}).get("verify_token")
    if ch and vt and q.get("hub.mode") == "subscribe" and q.get("hub.verify_token") == vt:
        return PlainTextResponse(q.get("hub.challenge", ""))
    return PlainTextResponse("forbidden", status_code=403)


@app.get("/bill-img/{bill_no}/{token}.png")
def bill_image(bill_no: str, token: str, d: int = 0):
    png = common.bill_image_response_data(bill_no, token, bool(d))
    if not png:
        return PlainTextResponse("not found", status_code=404)
    return Response(png, media_type="image/png", headers={"Cache-Control": "private, max-age=300"})


@app.get("/logout")
def logout():
    resp = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    resp.delete_cookie(common.SESSION_COOKIE)
    return resp
