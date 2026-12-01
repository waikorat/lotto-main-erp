"""
common.py — โมดูลกลางที่ "ระบบหลัก" และ "ระบบตัวแทน" ต้อง import ใช้ร่วมกัน

หลักการ: ทุกอย่างที่เกี่ยวกับโครงสร้างฐานข้อมูล / การดึงเรต / เลขอั้น / เลขที่บิล /
การคำนวณเงินรางวัล อยู่ที่ไฟล์นี้ที่เดียว เพื่อไม่ให้สองระบบตีความข้อมูลต่างกันอีก

ต้องตั้ง environment variable:
  DB_URI          (บังคับ)  เช่น postgresql://user:pass@host:6543/postgres
  SECRET_KEY      (แนะนำ)   ใช้เซ็นคุกกี้ session — ถ้าไม่ตั้ง จะสุ่มใหม่ทุกครั้งที่รัน (ล็อกอินหลุดเมื่อรีสตาร์ท)
  HASH_PASSWORDS  (ไม่บังคับ) "1" = เก็บรหัสผ่านแบบแฮชเมื่อสร้าง/เปลี่ยนรหัส
                    *** เปิดได้ต่อเมื่อระบบหลักอัปเดตให้ใช้ verify_password() แล้วเท่านั้น ***
  ADMIN_USERNAME / ADMIN_PASSWORD (ไม่บังคับ) สร้างแอดมินเริ่มต้นเมื่อตาราง Users ว่าง
"""
import base64
from html import escape as html_escape
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import urllib.error
import urllib.request
from urllib.parse import quote

import psycopg2
from jinja2 import Template as _Jinja

# ============================================================ การเชื่อมต่อ DB

DB_URI = os.environ.get("DB_URI")
if not DB_URI:
    raise RuntimeError("ต้องตั้งค่า environment variable DB_URI (ห้ามฝังรหัสผ่านฐานข้อมูลไว้ในโค้ด)")


@contextmanager
def db():
    """with db() as conn: ...  -> commit เมื่อสำเร็จ, rollback เมื่อเกิด exception, ปิดการเชื่อมต่อเสมอ"""
    conn = psycopg2.connect(DB_URI)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_thai_time():
    """เวลาไทย (UTC+7) แบบ naive datetime"""
    return datetime.now(timezone(timedelta(hours=7))).replace(tzinfo=None)


def like_escape(s):
    return str(s).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# ============================================================ บทบาท / สายงาน

ROLE_LEVEL = {"Admin": 0, "Master Agent": 1, "Agent": 2, "Member": 3}
CREATABLE_ROLES = {
    "Admin": ["Master Agent", "Agent", "Member"],
    "Master Agent": ["Agent", "Member"],
    "Agent": ["Member"],
    "Member": [],
}
MANAGER_ROLES = ("Admin", "Master Agent", "Agent")


def norm_role(role):
    r = (role or "").strip().lower()
    for k in ROLE_LEVEL:
        if k.lower() == r:
            return k
    return "Member"


def get_user(c, username):
    """คืน dict ของผู้ใช้ หรือ None  (ชื่อสายงานใช้คอลัมน์ parent_user เป็นมาตรฐาน)"""
    if not username:
        return None
    c.execute("SELECT id, username, role, parent_user FROM Users WHERE username=%s", (username,))
    r = c.fetchone()
    if not r:
        return None
    return {"id": r[0], "username": r[1], "role": norm_role(r[2]), "parent_user": r[3]}


def _is_root_admin(c, me):
    c.execute("SELECT id FROM Users WHERE LOWER(role)='admin' ORDER BY id LIMIT 1")
    r = c.fetchone()
    return bool(r) and r[0] == me["id"]


def direct_children(c, me):
    """ผู้ใช้ที่ me เป็น upline โดยตรง -> [(id, username, role)]
    บัญชีเก่าที่ไม่มี upline จริง (parent_user ว่าง/เป็นขีด "-"/ชื่อที่ไม่มีอยู่ในระบบ และไม่ใช่แอดมิน) ถือเป็นสายตรงของแอดมินคนแรก"""
    c.execute("SELECT id, username, role FROM Users WHERE id<>%s AND (LOWER(parent_user)=LOWER(%s) OR "
              "(%s AND NOT EXISTS (SELECT 1 FROM Users pp WHERE LOWER(pp.username) = LOWER(Users.parent_user)) AND LOWER(role)<>'admin')) ORDER BY id DESC",
              (me["id"], me["username"], _is_root_admin(c, me)))
    return c.fetchall()


def is_direct_child(c, me, user_id):
    try:
        user_id = int(user_id)
    except (TypeError, ValueError):
        return False
    return any(r[0] == user_id for r in direct_children(c, me))


def get_subtree(c, username):
    """username ของตัวเอง + ลูกข่ายทุกชั้น (กัน loop ด้วย UNION)"""
    c.execute(
        """WITH RECURSIVE t AS (
               SELECT username FROM Users WHERE username=%s
               UNION
               SELECT u.username FROM Users u JOIN t ON (
                   u.parent_user = t.username
                   OR (t.username = (SELECT username FROM Users WHERE LOWER(role)='admin' ORDER BY id LIMIT 1)
                       AND NOT EXISTS (SELECT 1 FROM Users pp WHERE LOWER(pp.username) = LOWER(u.parent_user)) AND LOWER(u.role) <> 'admin'))
           ) SELECT username FROM t""",
        (username,),
    )
    names = [r[0] for r in c.fetchall()]
    return names or [username]


# ============================================================ รหัสผ่าน / session

HASH_ENABLED = os.environ.get("HASH_PASSWORDS", "0") == "1"


def hash_password(pw):
    salt = secrets.token_hex(8)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 200_000).hex()
    return f"pbkdf2${salt}${dk}"


def verify_password(stored, given):
    """รองรับทั้งรหัสแบบแฮช (pbkdf2$...) และรหัสเดิมแบบ plaintext"""
    stored = stored or ""
    if stored.startswith("pbkdf2$"):
        try:
            _, salt, dk = stored.split("$")
        except ValueError:
            return False
        calc = hashlib.pbkdf2_hmac("sha256", given.encode(), salt.encode(), 200_000).hex()
        return hmac.compare_digest(dk, calc)
    return hmac.compare_digest(stored.encode(), given.encode())


def store_password(pw):
    return hash_password(pw) if HASH_ENABLED else pw


SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
if not os.environ.get("SECRET_KEY"):
    print("WARNING: ไม่ได้ตั้ง SECRET_KEY — session จะหมดอายุทุกครั้งที่รีสตาร์ท / รันหลาย worker ไม่ได้")
SESSION_COOKIE = "lotto_session"
SESSION_TTL = 12 * 3600


def _sign(data):
    return hmac.new(SECRET_KEY.encode(), data.encode(), hashlib.sha256).hexdigest()


def make_session(username):
    payload = f"{username}|{int(time.time()) + SESSION_TTL}"
    b = base64.urlsafe_b64encode(payload.encode()).decode().rstrip("=")   # ไม่ใส่ "=" ท้ายค่า เพราะทำให้เบราว์เซอร์/เซิร์ฟเวอร์ครอบคุกกี้ด้วยเครื่องหมายคำพูด
    return f"{b}.{_sign(b)}"


def read_session(value):
    """คืน username ถ้า cookie ถูกต้องและยังไม่หมดอายุ"""
    value = (value or "").strip().strip('"')
    if not value or "." not in value:
        return None
    b, sig = value.rsplit(".", 1)
    if not hmac.compare_digest(sig, _sign(b)):
        return None
    try:
        username, exp = base64.urlsafe_b64decode((b + "=" * (-len(b) % 4)).encode()).decode().rsplit("|", 1)
        if int(exp) < time.time():
            return None
        return username
    except Exception:
        return None


def get_session_user(c, cookie_value):
    uname = read_session(cookie_value)
    return get_user(c, uname) if uname else None


# ============================================================ เรต / ส่วนลด

RATE_KEYS = ["pay_3d", "pay_3tod", "pay_2d", "pay_run_top", "pay_run_bot",
             "disc_3d", "disc_2d", "disc_run", "disc_total"]
RATE_DEFAULTS = dict(pay_3d=500.0, pay_3tod=100.0, pay_2d=70.0, pay_run_top=3.2, pay_run_bot=4.2,
                     disc_3d=0.0, disc_2d=0.0, disc_run=0.0, disc_total=0.0)


def clean_rates(raw):
    """ตรวจและจำกัดช่วงค่าเรต: จ่าย 0..1,000,000 / ส่วนลด 0..100"""
    out = {}
    for k in RATE_KEYS:
        try:
            v = float(raw.get(k, RATE_DEFAULTS[k]))
        except (TypeError, ValueError):
            v = RATE_DEFAULTS[k]
        if not math.isfinite(v):
            v = RATE_DEFAULTS[k]
        hi = 100.0 if k.startswith("disc_") else 1_000_000.0
        out[k] = round(min(max(v, 0.0), hi), 2)
    return out


def parse_target(customer_id):
    """'5' -> ('Customer', 5) ; 'user_5' -> ('User', 5)  (raise ValueError ถ้าผิดรูปแบบ)"""
    s = str(customer_id).strip()
    if s.startswith("user_"):
        return "User", int(s[5:])
    return "Customer", int(s)


def target_key(t_type, t_id):
    return f"user_{t_id}" if t_type == "User" else str(t_id)


def get_rates(c, customer_id, lotto_name):
    """
    ดึงเรตจุดเดียวสำหรับทุกระบบ
    ลำดับ: เรตแยกหวย (CustomerLottoRates.target_id) -> เรตพื้นฐานของ Users/Customers
    คืน (dict, source) โดย source = 'lotto' | 'default' หรือ (None, None) ถ้าไม่พบผู้ใช้/ลูกค้า
    ส่วนลด 0 ใช้ค่า 0 จริง ส่วนอัตราจ่ายที่เป็น 0/ว่าง ใช้ค่าเริ่มต้น
    """
    cols = ", ".join(RATE_KEYS)
    c.execute(
        f"SELECT {cols} FROM CustomerLottoRates WHERE target_id=%s AND lotto_name=%s ORDER BY id DESC LIMIT 1",
        (str(customer_id), lotto_name),
    )
    row, source = c.fetchone(), "lotto"
    if not row:
        t_type, t_id = parse_target(customer_id)
        table = "Users" if t_type == "User" else "Customers"
        c.execute(f"SELECT {cols} FROM {table} WHERE id=%s", (t_id,))
        row, source = c.fetchone(), "default"
    if not row:
        return None, None
    out = {}
    for k, v in zip(RATE_KEYS, row):
        if v is None or (k.startswith("pay_") and float(v) <= 0):
            out[k] = RATE_DEFAULTS[k]      # อัตราจ่าย 0 ไม่มีความหมาย (ข้อมูลเก่าเก็บ 0 แทนค่าว่าง) -> ใช้ค่าเริ่มต้น
        else:
            out[k] = float(v)              # ส่วนลด 0 = ไม่มีส่วนลด ใช้ค่า 0 จริง
    return out, source


def disc_pct(r, kind):
    """kind = '3d' | '2d' | 'run' : ส่วนลดเฉพาะประเภท ถ้าเป็น 0 ใช้ส่วนลดรวม"""
    v = r.get(f"disc_{kind}", 0.0)
    return v if v > 0 else r.get("disc_total", 0.0)


# ============================================================ สิทธิ์กำหนดเรต/ส่วนลด (เฉพาะ upline และไม่เกินเรตของตัวเอง)

RATE_LABELS = {"pay_3d": "จ่าย 3ตัวตรง", "pay_3tod": "จ่าย 3ตัวโต๊ด", "pay_2d": "จ่าย 2ตัว",
               "pay_run_top": "จ่ายวิ่งบน", "pay_run_bot": "จ่ายวิ่งล่าง",
               "disc_3d": "ส่วนลด 3ตัว", "disc_2d": "ส่วนลด 2ตัว", "disc_run": "ส่วนลดวิ่ง"}


def can_set_rates_for(c, me, t_type, t_id):
    """ตั้งเรตให้ได้เฉพาะ: ลูกค้าที่ตัวเองเป็นเจ้าของ และผู้ใช้ที่ตัวเองเป็น upline โดยตรง (ตั้งให้ตัวเองไม่ได้ — ทุกบทบาทรวมแอดมิน)"""
    try:
        t_id = int(t_id)
    except (TypeError, ValueError):
        return False
    if t_type == "Customer":
        c.execute("SELECT 1 FROM Customers WHERE id=%s AND LOWER(owner_username)=LOWER(%s)", (t_id, me["username"]))
    elif t_type == "User":
        return t_id != me["id"] and is_direct_child(c, me, t_id)
    else:
        return False
    return bool(c.fetchone())


def get_rate_targets(c, me):
    """รายชื่อที่ตั้งเรตให้ได้ (ไม่รวมตัวเอง): ลูกค้าของตัวเอง + ผู้ใช้ที่ตัวเองเป็น upline โดยตรง"""
    out = []
    c.execute("SELECT id, name FROM Customers WHERE LOWER(owner_username)=LOWER(%s) ORDER BY id DESC", (me["username"],))
    for r in c.fetchall():
        out.append({"key": str(r[0]), "kind": "Customer", "id": r[0], "label": f"ลูกค้า: {r[1]}"})
    for r in direct_children(c, me):
        out.append({"key": f"user_{r[0]}", "kind": "User", "id": r[0], "label": f"สายงาน: {r[1]}"})
    return out


def check_rates_within(c, me, v, lotto_name=None):
    """ตรวจว่าเรตที่จะตั้ง (dict v จาก clean_rates) ไม่เกินเรตที่ me ได้รับ
    lotto_name=None -> เทียบกับเรตพื้นฐานของ me ; ระบุชื่อหวย -> เทียบกับเรตของ me ในหวยนั้น (ถ้าไม่มีเรตแยกใช้เรตพื้นฐาน)
    แอดมินเป็นต้นสาย ไม่จำกัดเพดาน  คืน None ถ้าผ่าน หรือข้อความผิดพลาด"""
    if me["role"] == "Admin":
        return None
    cap, _src = get_rates(c, f"user_{me['id']}", lotto_name or "")
    if not cap:
        return "ไม่พบเรตของบัญชีคุณ ไม่สามารถกำหนดเรตให้ผู้อื่นได้ (ให้ upline ตั้งเรตให้คุณก่อน)"
    errs = []
    for k in ("pay_3d", "pay_3tod", "pay_2d", "pay_run_top", "pay_run_bot"):
        if v[k] > cap[k] + 1e-9:
            errs.append(f"{RATE_LABELS[k]} {v[k]:g} เกินเรตของคุณ ({cap[k]:g})")
    for kind, k in (("3d", "disc_3d"), ("2d", "disc_2d"), ("run", "disc_run")):
        mine, want = disc_pct(cap, kind), disc_pct(v, kind)
        if want > mine + 1e-9:
            errs.append(f"{RATE_LABELS[k]} {want:g}% เกินส่วนลดของคุณ ({mine:g}%)")
    return "เกินเรตที่คุณได้รับ: " + " · ".join(errs) if errs else None


# ชนิดการเล่นตามจำนวนหลัก: (ชื่อประเภท, คีย์เรตจ่าย, ชนิดส่วนลด)  [ช่อง "บน", ช่อง "ล่าง"]
PLAYS = {
    3: (("3ตัวตรง", "pay_3d", "3d"), ("3ตัวโต๊ด", "pay_3tod", "3d")),
    2: (("2ตัวบน", "pay_2d", "2d"), ("2ตัวล่าง", "pay_2d", "2d")),
    1: (("วิ่งบน", "pay_run_top", "run"), ("วิ่งล่าง", "pay_run_bot", "run")),
}


def get_targets(c, me, include_self=True):
    """รายชื่อ 'ผู้ซื้อ' ที่ผู้ใช้คนนี้เข้าถึงได้ (ใช้ทั้งหน้าโพยและหน้าตั้งเรต)"""
    out = []
    if include_self:
        out.append({"key": f"user_{me['id']}", "kind": "User", "id": me["id"],
                    "label": f"user: {me['username']} (บัญชีตัวเอง)"})
    # ทุกบทบาท (รวมแอดมิน): เฉพาะลูกค้าที่ตัวเองสร้าง และผู้ใช้ที่ตัวเองเป็น upline โดยตรง
    c.execute("SELECT id, name, owner_username FROM Customers WHERE LOWER(owner_username)=LOWER(%s) ORDER BY id DESC",
              (me["username"],))
    custs = c.fetchall()
    users = [(r[0], r[1]) for r in direct_children(c, me)]
    for r in custs:
        out.append({"key": str(r[0]), "kind": "Customer", "id": r[0], "label": f"ลูกค้า: {r[1]}"})
    for r in users:
        out.append({"key": f"user_{r[0]}", "kind": "User", "id": r[0], "label": f"user: {r[1]}"})
    return out


def get_target_name(c, t_type, t_id):
    if t_type == "User":
        c.execute("SELECT username FROM Users WHERE id=%s", (t_id,))
    else:
        c.execute("SELECT name FROM Customers WHERE id=%s", (t_id,))
    r = c.fetchone()
    return r[0] if r else None


# ============================================================ งวด / เวลาปิดรับ / หมวดหมู่

_TIME_FORMATS = ("%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M:%S",
                 "%Y-%m-%d %H:%M:%S", "%d/%m/%Y %H:%M", "%d/%m/%Y %H:%M:%S")


def parse_timestamp(s):
    if not s:
        return None
    s = str(s).strip()
    for f in _TIME_FORMATS:
        try:
            return datetime.strptime(s, f)
        except ValueError:
            continue
    try:
        return datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def seconds_until(close_time):
    """วินาทีที่เหลือก่อนปิดรับ (ติดลบ/0 = ปิดแล้ว) หรือ None ถ้าไม่ระบุ/อ่านไม่ออก"""
    ct = parse_timestamp(close_time)
    if not ct:
        return None
    return int((ct - get_thai_time()).total_seconds())


def get_campaign(c, campaign_id):
    c.execute("SELECT id, lotto_name, draw_date, status, close_time, open_time FROM LotteryCampaigns WHERE id=%s", (campaign_id,))
    r = c.fetchone()
    if not r:
        return None
    return {"id": r[0], "lotto_name": clean_name(r[1]), "draw_date": clean_name(r[2]), "status": r[3],
            "close_time": r[4], "open_time": r[5]}


def campaign_open(camp):
    """คืน (เปิดรับไหม, เหตุผลถ้าปิด) — เช็คฝั่งเซิร์ฟเวอร์เสมอ ไม่พึ่ง JavaScript"""
    if camp["status"] != "Active":
        return False, "งวดนี้ถูกปิดโดยผู้ดูแลระบบ"
    so = seconds_until(camp.get("open_time"))          # ยังไม่ถึงเวลาเปิดรับ -> เปิดให้อัตโนมัติเมื่อถึงเวลา
    if so is not None and so > 0:
        return False, "ยังไม่ถึงเวลาเปิดรับแทง (เปิดรับ " + fmt_dt(camp.get("open_time")) + ")"
    s = seconds_until(camp["close_time"])
    if s is not None and s <= 0:
        return False, "หวยนี้ปิดรับแทงแล้ว"
    return True, ""


CATEGORY_ORDER = ["รัฐบาลไทย", "ลาว", "ฮานอย", "หุ้นต่างประเทศ", "หุ้น VIP", "อื่นๆ"]
_STOCK_KEYS = ["หุ้น", "nasdaq", "dow", "ดาวโจนส์", "s&p", "nikkei", "นิเคอิ", "dax", "เยอรมัน", "nifty", "อินเดีย",
               "kse", "ปากีสถาน", "อังกฤษ", "รัสเซีย", "จีน", "ญี่ปุ่น", "เกาหลี", "ไต้หวัน", "สิงคโปร์", "ฮั่งเส็ง",
               "ฮ่องกง", "อียิปต์", "ดาว", "ftse", "hang"]


def categorize(name):
    """จัดกลุ่มหวย: รัฐบาล / ลาว / ฮานอย / หุ้นต่างประเทศ / หุ้น VIP / อื่นๆ  (ลาว VIP อยู่กลุ่มลาว)"""
    n = (name or "").lower()
    if "รัฐบาล" in n:
        return "รัฐบาลไทย"
    if "ฮานอย" in n:
        return "ฮานอย"
    if "ลาว" in n:
        return "ลาว"
    if "vip" in n:
        return "หุ้น VIP"
    if any(k in n for k in _STOCK_KEYS):
        return "หุ้นต่างประเทศ"
    return "อื่นๆ"


_LOGOS = [
    (("ลาวพัฒนา",), "/static/" + quote("ลาวพัฒนาโลโก้.png")),
    (("รัฐบาล",), "/static/" + quote("สำนักงานสลากกินแบ่งรัฐบาล.png")),
    (("ฮานอย",), "/static/" + quote("สัญลักษณ์หวยฮานอย.png")),
    (("nasdaq",), "/static/image_4326b7.png"),
    (("s&p",), "/static/image_10cf86.png"),
    (("dow", "ดาวโจนส์"), "/static/" + quote("dow jones logo.png")),
    (("nikkei", "นิเคอิ"), "/static/image_0ff5ed.png"),
    (("dax", "เยอรมัน"), "/static/image_0ff24b.png"),
    (("nifty", "อินเดีย"), "/static/image_0feba1.jpg"),
    (("kse", "ปากีสถาน"), "/static/image_0f892c.png"),
    (("ลาว",), "https://upload.wikimedia.org/wikipedia/commons/5/56/Flag_of_Laos.svg"),
]
DEFAULT_LOGO = "https://cdn-icons-png.flaticon.com/512/10383/10383210.png"


def get_lotto_logo(lotto_name):
    n = (lotto_name or "").lower()
    for keys, url in _LOGOS:
        if any(k in n for k in keys):
            return url
    return DEFAULT_LOGO


# ============================================================ เวลางวด + การ์ดเลือกงวด (ใช้ร่วมกันสองระบบ)

def normalize_dt(s):
    """รับค่าจาก <input type=datetime-local> หรือรูปแบบอื่นที่ parse ได้ -> 'YYYY-MM-DDTHH:MM' (ผิดรูปแบบ/ว่าง = None)"""
    dt = parse_timestamp(s)
    return dt.strftime("%Y-%m-%dT%H:%M") if dt else None


def fmt_dt(s):
    dt = parse_timestamp(s)
    return dt.strftime("%d/%m/%Y %H:%M") if dt else "-"


def campaign_card_data(rows, href_fn, actions_fn=None):
    """rows: list ของ dict (id, lotto_name, draw_date, status, open_time, close_time, result_timestamp)
    คืน list ของ dict ที่ฝั่งเบราว์เซอร์ใช้วาดการ์ด/นับถอยหลัง"""
    out = []
    for r in rows:
        name, draw = clean_name(r["lotto_name"]), clean_name(r["draw_date"])
        close_s, open_s = seconds_until(r.get("close_time")), seconds_until(r.get("open_time"))
        old = r["status"] != "Active"
        rt = parse_timestamp(r.get("result_timestamp"))
        if rt and (get_thai_time() - rt).total_seconds() >= 2 * 86400:
            old = True
        if close_s is not None and close_s < -3 * 86400:
            old = True
        out.append({
            "id": r["id"], "name": name, "draw": draw, "status": r["status"], "group": categorize(name),
            "logo": get_lotto_logo(name), "href": href_fn(r), "actions": actions_fn(r) if actions_fn else [],
            "open_s": open_s, "close_s": close_s, "open_txt": fmt_dt(r.get("open_time")) if r.get("open_time") else "",
            "close_txt": fmt_dt(r.get("close_time")) if r.get("close_time") else "", "old": old,
        })
    return out


_CARDS_HTML = """
<style>
.lc-toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin:0 0 14px}
.lc-seg button{border:1px solid #6c757d;background:#fff;padding:6px 14px;font-weight:600;cursor:pointer}
.lc-seg button:first-child{border-radius:8px 0 0 8px}.lc-seg button:last-child{border-radius:0 8px 8px 0;border-left:0}
.lc-seg button.active{background:#0d6efd;border-color:#0d6efd;color:#fff}
.lc-gh{font-weight:700;font-size:1.25rem;margin:22px 0 10px;padding-bottom:4px;border-bottom:3px solid #198754}
.lc-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(290px,1fr));gap:14px}
.lc-card{border-radius:10px;box-shadow:0 2px 6px rgba(0,0,0,.18);overflow:hidden;display:flex;flex-direction:column}
.lc-main{display:flex;gap:12px;padding:14px;color:inherit;text-decoration:none;flex:1}
.lc-logo{width:74px;height:58px;object-fit:contain;flex:none}
.lc-name{font-size:1.3rem;font-weight:800;line-height:1.2;word-break:break-word}
.lc-draw{font-size:1.05rem;font-weight:700;margin-top:3px}
.lc-t{font-size:.85rem;margin-top:3px}.lc-cd{font-size:1.1rem;font-weight:700;margin-top:6px}
.lc-open{background:#28a745;color:#fff}.lc-open .lc-main:hover{background:#23963d}
.lc-closed,.lc-upcoming{background:#fff;color:#222;border:1px solid #d9d9d9}.lc-upcoming{border-left:6px solid #0d6efd}
.lc-done{background:#ececec;color:#666;border:1px solid #d0d0d0}
.lc-closed .lc-cd{color:#dc3545}.lc-upcoming .lc-cd{color:#0d6efd}
.lc-act{display:flex;gap:6px;padding:6px 10px;background:rgba(0,0,0,.08)}
.lc-act a{font-size:.78rem;font-weight:700;color:#000;background:#fff;border-radius:5px;padding:2px 8px;text-decoration:none}
</style>
<div class="lc-toolbar">
  <div class="lc-seg"><button type="button" data-mode="time">⏱ เรียงตามเวลาปิดรับ</button><button type="button" data-mode="group">🗂 แยกกลุ่มหวย</button></div>
  {% if show_old_toggle %}<label class="fw-bold small"><input type="checkbox" id="lc-old"> แสดงงวดที่ปิดแล้ว / เก่า</label>{% endif %}
  <span class="small text-muted" id="lc-count"></span>
</div>
<div id="lc-root"></div>
<script type="application/json" id="lc-data">{{ payload|tojson }}</script>
<script>
(function(){
var P=JSON.parse(document.getElementById('lc-data').textContent),cards=P.cards,root=document.getElementById('lc-root');
var t0=Date.now(),mode='time',showOld=false,btns=document.querySelectorAll('.lc-seg button');
try{mode=localStorage.getItem('lc_mode')||'time';}catch(e){}
function el(){return (Date.now()-t0)/1000;}
function stOf(c){if(c.status!=='Active')return 'done';var e=el();
 if(c.open_s!==null&&c.open_s-e>0)return 'upcoming';
 if(c.close_s!==null&&c.close_s-e<=0)return 'closed';return 'open';}
function p2(n){return (n<10?'0':'')+n;}
function fmt(s){s=Math.max(0,Math.floor(s));var d=Math.floor(s/86400);s%=86400;
 return (d?d+' วัน ':'')+p2(Math.floor(s/3600))+':'+p2(Math.floor(s%3600/60))+':'+p2(s%60);}
function cd(c,st){var e=el();
 if(st==='open')return c.close_s===null?'เปิดรับแทง':'ปิดรับใน '+fmt(c.close_s-e);
 if(st==='upcoming')return 'เปิดรับใน '+fmt(c.open_s-e);
 return st==='closed'?'ปิดรับแล้ว':'ปิดงวดแล้ว';}
function rank(c,st){var e=el();
 if(st==='open')return [0,c.close_s===null?1e12:c.close_s-e];
 if(st==='upcoming')return [1,c.open_s-e];
 if(st==='closed')return [2,e-(c.close_s||0)];return [3,0];}
function cmp(a,b){var x=rank(a.c,a.st),y=rank(b.c,b.st);return x[0]-y[0]||x[1]-y[1];}
function mk(tag,cls,txt){var n=document.createElement(tag);if(cls)n.className=cls;if(txt!==undefined)n.textContent=txt;return n;}
function build(c,st){
 var d=mk('div','lc-card lc-'+st),a=mk(c.href&&st!=='done'?'a':'div','lc-main');
 if(a.tagName==='A')a.href=c.href;
 var im=mk('img','lc-logo');im.alt='';im.src=c.logo;im.onerror=function(){this.onerror=null;this.src=P.default_logo;};a.appendChild(im);
 var b=mk('div');b.appendChild(mk('div','lc-name',c.name));b.appendChild(mk('div','lc-draw','งวด '+c.draw));
 if(c.open_txt)b.appendChild(mk('div','lc-t','เวลาเปิดรับ '+c.open_txt));
 b.appendChild(mk('div','lc-t','เวลาปิดรับ '+(c.close_txt||'-')));
 var s=mk('div','lc-cd',cd(c,st));s.setAttribute('data-cd',c.id);b.appendChild(s);a.appendChild(b);d.appendChild(a);
 if(c.actions&&c.actions.length){var x=mk('div','lc-act');c.actions.forEach(function(t){var l=mk('a','',t[0]);l.href=t[1];x.appendChild(l);});d.appendChild(x);}
 return d;}
function grid(list){var g=mk('div','lc-grid');list.forEach(function(o){g.appendChild(build(o.c,o.st));});return g;}
function render(){
 root.textContent='';
 var list=cards.map(function(c){return {c:c,st:stOf(c)};}).filter(function(o){return showOld||!(o.c.old||o.st==='done');}).sort(cmp);
 document.getElementById('lc-count').textContent=list.length+' งวด';
 if(!list.length){root.appendChild(mk('div','alert alert-warning text-center fw-bold','ยังไม่มีงวดหวยที่เปิดอยู่ในขณะนี้'));return;}
 if(mode==='group'){P.order.forEach(function(g){var l=list.filter(function(o){return o.c.group===g;});
  if(l.length){root.appendChild(mk('div','lc-gh','🎯 '+g+' ('+l.length+')'));root.appendChild(grid(l));}});}
 else root.appendChild(grid(list));
 cards.forEach(function(c){c._st=stOf(c);});}
function tick(){var ch=false;cards.forEach(function(c){if(c._st!==stOf(c))ch=true;});
 if(ch){render();return;}
 cards.forEach(function(c){var n=root.querySelector('[data-cd="'+c.id+'"]');if(n)n.textContent=cd(c,stOf(c));});}
btns.forEach(function(b){b.onclick=function(){mode=b.getAttribute('data-mode');try{localStorage.setItem('lc_mode',mode);}catch(e){}
 btns.forEach(function(x){x.classList.toggle('active',x===b);});render();};
 b.classList.toggle('active',b.getAttribute('data-mode')===mode);});
var o=document.getElementById('lc-old');if(o)o.onchange=function(){showOld=o.checked;render();};
render();setInterval(tick,1000);
})();
</script>
"""


def render_campaign_cards(rows, href_fn, actions_fn=None, show_old_toggle=False):
    """HTML (ปลอดภัยต่อ XSS: ข้อมูลส่งเป็น JSON แล้ววาดด้วย textContent) — เอาไปแทรกในหน้าได้เลย"""
    payload = {"cards": campaign_card_data(rows, href_fn, actions_fn), "order": CATEGORY_ORDER,
               "default_logo": DEFAULT_LOGO}
    return _Jinja(_CARDS_HTML, autoescape=True).render(payload=payload, show_old_toggle=show_old_toggle)


# ============================================================ เลขอั้น

_INVISIBLE = "[[:space:]\u00a0\u200b\u200c\u200d\ufeff]"      # รูปแบบ regex ของ Postgres


def clean_name(x):
    """ตัดช่องว่าง/อักขระล่องหนที่หัวท้ายชื่อ (ชื่อหวยในฐานข้อมูลเก่าอาจมีตัวแฝงทำให้เทียบกันไม่ตรง)"""
    return re.sub(r"^[\s\u00a0\u200b-\u200d\ufeff]+|[\s\u00a0\u200b-\u200d\ufeff]+$", "", str(x or ""))


def _name_key(x):
    """ชื่อสำหรับเทียบ: ตัดอักขระว่าง/ล่องหนทุกตำแหน่ง"""
    return re.sub(r"[\s\u00a0\u200b-\u200d\ufeff]+", "", str(x or ""))


_LOTTO_COND = f"(lotto_name IS NULL OR regexp_replace(lotto_name, '{_INVISIBLE}', '', 'g') = %s)"


def _draw_match(a, b):
    """งวดตรงกันแบบเดียวกับที่ระบบหลักใช้ (เท่ากัน หรือ มีข้อความอีกฝั่งอยู่ภายใน)"""
    a, b = (a or "").strip().lower(), (b or "").strip().lower()
    return bool(a) and bool(b) and (a == b or a in b or b in a)


def get_blocked_map(c, lotto_name, draw_date):
    """{เลข: สถานะ}  — 'ปิดรับ' ชนะ 'จ่ายครึ่ง' ถ้าเลขเดียวกันมีทั้งสองสถานะ
    ใช้ได้กับแถวเก่าที่ยังไม่มี lotto_name (NULL = อั้นทุกตลาดในงวดนั้น)"""
    c.execute(
        "SELECT raw_num, status FROM BlockedNumbers "
        "WHERE (draw_date=%s OR draw_date ILIKE %s) AND " + _LOTTO_COND,
        (draw_date, f"%{like_escape(draw_date)}%", _name_key(lotto_name)),
    )
    out = {}
    for num, st in c.fetchall():
        if not num:
            continue
        k = str(num).strip()
        if out.get(k) == "ปิดรับ":
            continue
        out[k] = str(st)
    return out


def get_blocked_map_for(c, seller, lotto_name, draw_date):
    """เลขอั้นของระบบ + เลขอั้นเฉพาะของเจ้ามือรายย่อย (ถ้าผู้ขายคือเจ้ามือ)  'ปิดรับ' ชนะ 'จ่ายครึ่ง'"""
    out = get_blocked_map(c, lotto_name, draw_date)
    if seller:
        c.execute("SELECT num, status FROM DealerBlocked WHERE dealer=%s AND lotto_name=%s AND draw_date=%s", (seller, lotto_name, draw_date))
        for n, st in c.fetchall():
            if out.get(n) != "ปิดรับ":
                out[n] = st
    return out


def get_blocked_display(c, lotto_name, draw_date):
    """คืน (ปิดรับ, 3ตัวจ่ายครึ่ง, 2ตัวจ่ายครึ่ง) เป็นข้อความคั่นด้วยคอมม่า"""
    base = ("SELECT raw_num, status, type FROM BlockedNumbers "
            "WHERE (draw_date=%s OR draw_date ILIKE %s) AND " + _LOTTO_COND)
    args = (draw_date, f"%{like_escape(draw_date)}%", _name_key(lotto_name))
    c.execute(base + " AND is_raw = TRUE", args)
    rows = c.fetchall()
    if not rows:
        c.execute(base, args)
        rows = c.fetchall()
    closed, d3, d2 = [], [], []
    seen = set()
    for num, st, tp in rows:
        if not num:
            continue
        s = str(num).strip()
        if st == "ปิดรับ":
            bucket = closed
        elif len(s) == 3 or tp == "3ตัว":
            bucket = d3
        elif len(s) == 2 or tp == "2ตัว":
            bucket = d2
        else:
            continue
        if (id(bucket), s) not in seen:
            seen.add((id(bucket), s))
            bucket.append(s)
    return ", ".join(closed), ", ".join(d3), ", ".join(d2)


# ============================================================ เลขที่บิล

_TH_MONTHS = {
    "มกราคม": 1, "กุมภาพันธ์": 2, "มีนาคม": 3, "เมษายน": 4, "พฤษภาคม": 5, "มิถุนายน": 6,
    "กรกฎาคม": 7, "สิงหาคม": 8, "กันยายน": 9, "ตุลาคม": 10, "พฤศจิกายน": 11, "ธันวาคม": 12,
    "ม.ค.": 1, "ก.พ.": 2, "มี.ค.": 3, "เม.ย.": 4, "พ.ค.": 5, "มิ.ย.": 6,
    "ก.ค.": 7, "ส.ค.": 8, "ก.ย.": 9, "ต.ค.": 10, "พ.ย.": 11, "ธ.ค.": 12,
}


def extract_date_to_string(draw_date):
    """'16 ตุลาคม 2026' / '16/10/2026' / '2026-10-16' -> '161026'  (รองรับปี พ.ศ.)"""
    s = str(draw_date or "")
    day = month = year = None
    for name, num in sorted(_TH_MONTHS.items(), key=lambda kv: -len(kv[0])):
        if name in s:
            month = num
            nums = re.findall(r"\d+", s)
            if nums:
                day = int(nums[0])
            if len(nums) >= 2:
                year = int(nums[-1])
            break
    if month is None:
        nums = re.findall(r"\d+", s)
        if len(nums) >= 3:
            if len(nums[0]) == 4:      # ISO: ปี-เดือน-วัน
                year, month, day = int(nums[0]), int(nums[1]), int(nums[2])
            else:
                day, month, year = int(nums[0]), int(nums[1]), int(nums[2])
    if day and month and year:
        if year > 2400:
            year -= 543
        return f"{day:02d}{month:02d}{year % 100:02d}"
    return get_thai_time().strftime("%d%m%y")


def bill_prefix(lotto_name):
    n = str(lotto_name or "").lower()
    if "รัฐบาล" in n or "ไทย" in n:
        return "TH"
    if "ลาว" in n:
        return "LO"
    if "ฮานอย" in n or "เวียดนาม" in n:
        return "HN"
    if "มาเลย์" in n:
        return "MY"
    if "หุ้น" in n or any(k in n for k in ("nasdaq", "dow", "s&p", "nikkei", "dax", "nifty", "kse")):
        return "ST"
    if "ยี่กี" in n or "ปิงปอง" in n:
        return "YG"
    return "OT"


def generate_bill_no(c, lotto_name, draw_date, t_type, t_id):
    """เลขที่บิลไม่ซ้ำข้ามประเภท: ลูกค้า=C<id>, ผู้ใช้=U<id>  เช่น TH161026-C5-B01
    ลำดับ B?? นับตามหวย+งวด+ผู้ซื้อ และตรวจซ้ำก่อนคืนค่า (เรียกภายใน transaction เดียวกับตอน INSERT)"""
    tag = ("U" if t_type == "User" else "C") + str(t_id)
    head = f"{bill_prefix(lotto_name)}{extract_date_to_string(draw_date)}-{tag}-B"
    c.execute(
        "SELECT COUNT(DISTINCT bill_no) FROM Transactions "
        "WHERE customer_id=%s AND customer_type=%s AND lotto_name=%s AND draw_date=%s",
        (t_id, t_type, lotto_name, draw_date),
    )
    seq = (c.fetchone()[0] or 0) + 1
    while True:
        bill_no = f"{head}{seq:02d}"
        c.execute("SELECT 1 FROM Transactions WHERE bill_no=%s LIMIT 1", (bill_no,))
        if not c.fetchone():
            return bill_no
        seq += 1


# ============================================================ ยอดขายเรียลไทม์ (แอดมิน) + เจาะลึกตามสายงาน

BUILD = "2026-12-01.3"      # หมายเลขรุ่นของ common.py (แสดงในหน้ายอดขายสดและ log ตอนสตาร์ต)

_SALES_COLS = "COALESCE(SUM(amount),0), COALESCE(SUM(discount),0), COALESCE(SUM(net),0), COUNT(DISTINCT bill_no), COUNT(*)"


def _sales_filter(c, f):
    """f: '' = ทั้งหมด | 'today' = วันนี้ | 'c:<id>' = งวดนั้น  -> (เงื่อนไข SQL, พารามิเตอร์)"""
    f = (f or "").strip()
    if f == "today":
        return " AND timestamp LIKE %s", (get_thai_time().strftime("%d/%m/%Y") + "%",)
    if f.startswith("c:"):
        camp = get_campaign(c, int(f[2:])) if f[2:].isdigit() else None
        if camp:
            return (" AND draw_date = %s AND regexp_replace(lotto_name, '" + _INVISIBLE + "', '', 'g') = %s",
                    (camp["draw_date"], _name_key(camp["lotto_name"])))
    return "", ()


def _agg(row):
    return {"amount": float(row[0] or 0), "discount": float(row[1] or 0), "net": float(row[2] or 0),
            "bills": int(row[3] or 0), "items": int(row[4] or 0)}


def _zero():
    return {"amount": 0.0, "discount": 0.0, "net": 0.0, "bills": 0, "items": 0}


def _add(a, b):
    for k in a:
        a[k] += b[k]


def live_sales_options(c):
    out = [{"value": "", "label": "ทุกงวด"}, {"value": "today", "label": "เฉพาะรายการที่คีย์วันนี้"}]
    c.execute("SELECT id, lotto_name, draw_date FROM LotteryCampaigns ORDER BY id DESC LIMIT 60")
    for r in c.fetchall():
        out.append({"value": f"c:{r[0]}", "label": f"{clean_name(r[1])} งวด {clean_name(r[2])}"})
    return out


def live_sales_data(c, root, node, f=""):
    """ยอดขายของ 'node' (username) แยกเป็นแถว: ลูกค้าของเขา / บัญชีตัวเอง / ผู้ใช้ใต้สายงานโดยตรง (รวมยอดทั้งสายของคนนั้น)
    ยอดรวมของแถวทั้งหมด = ยอดของทั้งสายที่ node ดูแล (ไม่นับซ้ำ)  root = แอดมินที่เรียกดู (จำกัดให้ดูได้เฉพาะภายใต้ root)"""
    nu = get_user(c, node) or get_user(c, root)
    if not nu:
        return None
    sub_root = get_subtree(c, root)
    if nu["username"] not in sub_root:
        nu = get_user(c, root)
    node = nu["username"]
    where, wargs = _sales_filter(c, f)
    rows, total = [], _zero()

    # 1) ลูกค้าของ node (ที่ node คีย์ให้)
    c.execute(f"SELECT customer_id, MAX(customer_name), {_SALES_COLS} FROM Transactions "
              f"WHERE username=%s AND COALESCE(customer_type,'Customer')='Customer'{where} GROUP BY customer_id",
              (node, *wargs))
    for r in c.fetchall():
        d = _agg(r[2:])
        rows.append({"kind": "customer", "name": r[1] or f"ลูกค้า #{r[0]}", "key": None, **d})

    # 2) ผู้ใช้ใต้สายงานโดยตรง (child) และยอดที่ node คีย์ให้ผู้ใช้เหล่านั้น
    children = {r[1]: {"id": r[0], "role": norm_role(r[2])} for r in direct_children(c, nu)}
    by_child = {u: _zero() for u in children}
    if children:
        sub = [u for u in get_subtree(c, node) if u != node]
        owner_of = {}
        if sub:
            c.execute("SELECT username, parent_user FROM Users WHERE username = ANY(%s)", (sub,))
            parent = {r[0]: r[1] for r in c.fetchall()}
            for u in sub:                                   # หา child ชั้นแรกที่เป็นต้นสายของ u (หรือ u เอง)
                cur, guard = u, 0
                while cur and cur not in children and guard < 50:
                    cur, guard = (parent.get(cur) or None), guard + 1
                if cur in children:
                    owner_of[u] = cur
            c.execute(f"SELECT username, {_SALES_COLS} FROM Transactions WHERE username = ANY(%s){where} GROUP BY username",
                      (sub, *wargs))
            for r in c.fetchall():
                ch = owner_of.get(r[0])
                if ch:
                    _add(by_child[ch], _agg(r[1:]))
    c.execute(f"SELECT customer_id, {_SALES_COLS} FROM Transactions WHERE username=%s AND customer_type='User'{where} "
              f"GROUP BY customer_id", (node, *wargs))
    id_to_child = {v["id"]: u for u, v in children.items()}
    for r in c.fetchall():
        d = _agg(r[1:])
        try:
            cid = int(r[0])
        except (TypeError, ValueError):
            cid = None
        if cid in id_to_child:
            _add(by_child[id_to_child[cid]], d)
        elif cid == nu["id"]:
            rows.append({"kind": "self", "name": f"บัญชีตัวเอง ({node})", "key": None, **d})
        else:
            rows.append({"kind": "other", "name": "ผู้ใช้อื่นนอกสายตรง", "key": None, **d})
    for u, d in by_child.items():
        rows.append({"kind": "user", "name": u, "key": u, "role": children[u]["role"], **d})

    # 3) ยอดที่ upline คีย์ให้บัญชีนี้ (แสดงตอนเจาะลึกเข้ามาในบัญชี)
    if nu.get("parent_user") and node != root:
        c.execute(f"SELECT {_SALES_COLS} FROM Transactions WHERE LOWER(username)=LOWER(%s) AND customer_type='User' "
                  f"AND customer_id=%s{where}", (nu["parent_user"], nu["id"], *wargs))
        d = _agg(c.fetchone())
        if d["items"]:
            rows.append({"kind": "upline", "name": f"คีย์ให้โดย upline ({nu['parent_user']})", "key": None, **d})

    # ลูกค้าของ node ที่ยังไม่มียอด แสดงเป็น 0 เพื่อให้เห็นครบทุกราย
    c.execute("SELECT id, name FROM Customers WHERE LOWER(owner_username)=LOWER(%s) ORDER BY name", (node,))
    have = {r["name"] for r in rows if r["kind"] == "customer"}
    for cid, cname in c.fetchall():
        if (cname or f"ลูกค้า #{cid}") not in have:
            rows.append({"kind": "customer", "name": cname or f"ลูกค้า #{cid}", "key": None, **_zero()})
    rows = [r for r in rows if r["items"] or r["kind"] in ("user", "customer")]
    for r in rows:
        _add(total, {k: r[k] for k in total})
    rows.sort(key=lambda r: (-r["amount"], r["name"]))
    # เส้นทาง (breadcrumb) จาก root ถึง node
    path, cur, guard = [], node, 0
    while cur and guard < 50:
        path.append(cur)
        if cur.lower() == root.lower():
            break
        u = get_user(c, cur)
        cur, guard = (u or {}).get("parent_user"), guard + 1
    path.reverse()
    return {"node": node, "path": path, "rows": rows, "total": total, "build": BUILD,
            "updated": get_thai_time().strftime("%d/%m/%Y %H:%M:%S")}


_LIVE_HTML = """
<style>
.ls-wrap{max-width:1250px;margin:0 auto}
.ls-bar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:12px}
.ls-crumb button{border:0;background:none;color:#0d6efd;font-weight:700;padding:2px 4px;cursor:pointer}
.ls-crumb span.sep{color:#888}.ls-crumb button:last-child{color:#222;cursor:default}
.ls-table th{background:#212529;color:#fff;text-align:center;white-space:nowrap}
.ls-table td.num{text-align:right;font-variant-numeric:tabular-nums}
.ls-table tr.drill{cursor:pointer}.ls-table tr.drill:hover{background:#fff3cd}
.ls-bar2{height:8px;background:#e9ecef;border-radius:4px;min-width:90px}.ls-bar2 i{display:block;height:8px;background:#198754;border-radius:4px}
.ls-pill{display:inline-block;padding:1px 8px;border-radius:10px;font-size:.75rem;font-weight:700;color:#fff}
.ls-user{background:#0d6efd}.ls-customer{background:#6c757d}.ls-self,.ls-upline,.ls-other{background:#b58900}
.ls-live{display:inline-block;width:10px;height:10px;border-radius:50%;background:#198754;margin-right:6px;animation:lsp 1.2s infinite}
@keyframes lsp{50%{opacity:.25}}
.ls-tot td{font-weight:800;background:#f8f9fa}
</style>
<div class="ls-wrap">
  <div class="ls-bar">
    <label class="fw-bold">ช่วงข้อมูล:</label>
    <select id="ls-f" class="form-select form-select-sm" style="max-width:340px">
      {% for o in options %}<option value="{{ o.value }}">{{ o.label }}</option>{% endfor %}
    </select>
    <label class="small"><input type="checkbox" id="ls-auto" checked> รีเฟรชอัตโนมัติทุก 5 วินาที</label>
    <button class="btn btn-sm btn-outline-primary" id="ls-now" type="button">🔄 รีเฟรชตอนนี้</button>
    <span class="small text-muted"><span class="ls-live"></span><span id="ls-upd">กำลังโหลด...</span></span>
  </div>
  <div class="ls-crumb mb-2" id="ls-path"></div>
  <div class="alert alert-info py-1 small mb-2">💡 ดับเบิลคลิกที่แถว <b>สายงาน</b> (สีน้ำเงิน) เพื่อดูว่ายอดมาจากผู้ซื้อ/ผู้ใช้ใต้สายงานรายใดบ้าง · บนมือถือแตะปุ่ม "เจาะลึก"</div>
  <div class="table-responsive"><table class="table table-bordered table-sm ls-table bg-white">
    <thead><tr><th>ชื่อ</th><th>ประเภท</th><th>ยอดแทง</th><th>ส่วนลด</th><th>สุทธิ</th><th>บิล</th><th>รายการ</th><th style="width:140px">สัดส่วน</th><th></th></tr></thead>
    <tbody id="ls-body"></tbody>
  </table></div>
</div>
<script>
(function(){
var URL0="{{ data_url }}",node="",busy=false,body=document.getElementById('ls-body'),sel=document.getElementById('ls-f');
var KIND={user:'สายงาน',customer:'ลูกค้า',self:'บัญชีตัวเอง',upline:'คีย์โดย upline',other:'อื่นๆ'};
function nf(v){return Number(v).toLocaleString('th-TH',{minimumFractionDigits:2,maximumFractionDigits:2});}
function mk(t,c,x){var n=document.createElement(t);if(c)n.className=c;if(x!==undefined)n.textContent=x;return n;}
function load(){if(busy)return;busy=true;
 var u=URL0+(URL0.indexOf('?')<0?'?':'&')+'node='+encodeURIComponent(node)+'&f='+encodeURIComponent(sel.value);
 fetch(u,{credentials:'same-origin'}).then(function(r){if(!r.ok)throw new Error(r.status);return r.json();}).then(function(d){busy=false;draw(d);})
 .catch(function(){busy=false;document.getElementById('ls-upd').textContent='โหลดข้อมูลไม่สำเร็จ (จะลองใหม่)';});}
function go(n){node=n;load();}
function draw(d){node=d.node;
 var p=document.getElementById('ls-path');p.textContent='';
 d.path.forEach(function(n,i){if(i){p.appendChild(mk('span','sep',' › '));}var b=mk('button','',i===0?'🏠 '+n:n);b.type='button';b.onclick=function(){go(n);};p.appendChild(b);});
 body.textContent='';var tot=d.total.amount||1;
 d.rows.forEach(function(r){var tr=mk('tr',r.key?'drill':'');
  var nm=mk('td','',r.name+(r.role?' ('+r.role+')':''));tr.appendChild(nm);
  var k=mk('td');k.style.textAlign='center';k.appendChild(mk('span','ls-pill ls-'+r.kind,KIND[r.kind]||r.kind));tr.appendChild(k);
  [r.amount,r.discount,r.net].forEach(function(v){tr.appendChild(mk('td','num',nf(v)));});
  tr.appendChild(mk('td','num',r.bills));tr.appendChild(mk('td','num',r.items));
  var bar=mk('td');var o=mk('div','ls-bar2'),i=mk('i');i.style.width=Math.min(100,r.amount/tot*100)+'%';o.appendChild(i);bar.appendChild(o);tr.appendChild(bar);
  var a=mk('td');a.style.textAlign='center';
  if(r.key){tr.ondblclick=function(){go(r.key);};var bt=mk('button','btn btn-sm btn-outline-primary py-0','🔍 เจาะลึก');bt.type='button';bt.onclick=function(){go(r.key);};a.appendChild(bt);}
  tr.appendChild(a);body.appendChild(tr);});
 if(!d.rows.length){var tr=mk('tr'),td=mk('td','text-center text-muted py-3','ยังไม่มียอดขายในช่วงนี้');td.colSpan=9;tr.appendChild(td);body.appendChild(tr);}
 var t=mk('tr','ls-tot');t.appendChild(mk('td','','รวมทั้งหมด'));t.appendChild(mk('td'));
 [d.total.amount,d.total.discount,d.total.net].forEach(function(v){t.appendChild(mk('td','num',nf(v)));});
 t.appendChild(mk('td','num',d.total.bills));t.appendChild(mk('td','num',d.total.items));t.appendChild(mk('td'));t.appendChild(mk('td'));body.appendChild(t);
 document.getElementById('ls-upd').textContent='อัปเดตล่าสุด '+d.updated+' · รุ่น '+(d.build||'เก่า')+' · พบ '+d.rows.length+' รายการ';}
sel.onchange=load;document.getElementById('ls-now').onclick=load;
setInterval(function(){if(document.getElementById('ls-auto').checked&&!document.hidden)load();},5000);
load();
})();
</script>
"""


def render_live_sales(c, data_url):
    return _Jinja(_LIVE_HTML, autoescape=True).render(options=live_sales_options(c), data_url=data_url)


# ============================================================ เงินรางวัล (ใช้ตรรกะเดียวกับหน้า results ของระบบหลัก)

def row_payout(num, ttype, amt, rate, prize_1, bottom_2, half_set):
    num, ttype = str(num).strip(), str(ttype).strip()
    win = False
    if ttype == "3ตัวตรง":
        win = bool(prize_1) and num == prize_1
    elif ttype == "3ตัวโต๊ด":
        win = bool(prize_1) and sorted(num) == sorted(prize_1) and num != prize_1
    elif ttype == "2ตัวบน":
        win = bool(prize_1) and len(prize_1) >= 2 and num == prize_1[-2:]
    elif ttype == "2ตัวล่าง":
        win = bool(bottom_2) and num == bottom_2
    elif ttype == "วิ่งบน":
        win = bool(prize_1) and num in prize_1
    elif ttype == "วิ่งล่าง":
        win = bool(bottom_2) and num in bottom_2
    if not win:
        return 0.0
    rate = float(rate or 0)
    if num in half_set:
        rate /= 2.0
    return float(amt or 0) * rate


def find_result(results, draw_date):
    """results = {draw_date: (prize_1, bottom_2)} -> (prize_1, bottom_2) หรือ None"""
    if draw_date in results:
        return results[draw_date]
    for k, v in results.items():
        if _draw_match(draw_date, k):
            return v
    return None


# ============================================================ Migration (รันที่เดียว ใช้ IF NOT EXISTS ทั้งหมด)

def _rate_cols(table):
    return [f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {k} NUMERIC DEFAULT {RATE_DEFAULTS[k]}"
            for k in RATE_KEYS]


MIGRATIONS = [
    # ---- ตารางหลัก (นิยามเดียวกับระบบหลัก ใครรันก่อนก็ได้ผลเหมือนกัน) ----
    "CREATE TABLE IF NOT EXISTS Users (id SERIAL PRIMARY KEY, username TEXT, password TEXT, "
    "role TEXT DEFAULT 'Member', parent_user TEXT)",
    "CREATE TABLE IF NOT EXISTS Customers (id SERIAL PRIMARY KEY, name TEXT, owner_username TEXT, "
    "discount_type INTEGER DEFAULT 1)",
    "CREATE TABLE IF NOT EXISTS LotteryCampaigns (id SERIAL PRIMARY KEY, lotto_name TEXT, draw_date TEXT, "
    "status TEXT DEFAULT 'Active', close_time TEXT)",
    "CREATE TABLE IF NOT EXISTS BlockedNumbers (id SERIAL PRIMARY KEY, draw_date TEXT, raw_num TEXT, "
    "status TEXT, type TEXT)",
    "CREATE TABLE IF NOT EXISTS TempDraft (id SERIAL PRIMARY KEY, username TEXT, customer_id TEXT, "
    "customer_type TEXT, num TEXT, type TEXT)",
    "CREATE TABLE IF NOT EXISTS Transactions (id SERIAL PRIMARY KEY, draw_date TEXT, timestamp TEXT, "
    "username TEXT, customer_id INTEGER, customer_name TEXT, customer_type TEXT, bill_no TEXT, num TEXT, "
    "type TEXT, amount NUMERIC DEFAULT 0, status TEXT, discount NUMERIC DEFAULT 0, net NUMERIC DEFAULT 0, "
    "payout_rate NUMERIC DEFAULT 0, lotto_name TEXT)",
    "CREATE TABLE IF NOT EXISTS DrawResults (id SERIAL PRIMARY KEY, draw_date TEXT UNIQUE, prize_1 TEXT, bottom_2 TEXT)",
    "CREATE TABLE IF NOT EXISTS CancelledTransactions (id SERIAL PRIMARY KEY, orig_id INTEGER, draw_date TEXT, timestamp TEXT, "
    "username TEXT, customer_id INTEGER, customer_name TEXT, customer_type TEXT, bill_no TEXT, num TEXT, type TEXT, "
    "amount NUMERIC DEFAULT 0, status TEXT, discount NUMERIC DEFAULT 0, net NUMERIC DEFAULT 0, payout_rate NUMERIC DEFAULT 0, "
    "lotto_name TEXT, cancelled_by TEXT, cancelled_at TEXT, reason TEXT)",
    "ALTER TABLE Users ADD COLUMN IF NOT EXISTS credit_enabled BOOLEAN DEFAULT FALSE",
    "ALTER TABLE Customers ADD COLUMN IF NOT EXISTS credit_enabled BOOLEAN DEFAULT FALSE",
    "ALTER TABLE Customers ADD COLUMN IF NOT EXISTS link_code TEXT",
    "UPDATE Customers SET link_code = upper(substr(md5(random()::text || id::text), 1, 6)) WHERE link_code IS NULL OR link_code = ''",
    "CREATE TABLE IF NOT EXISTS Payments (id SERIAL PRIMARY KEY, seller TEXT, buyer_type TEXT, buyer_id INTEGER, direction TEXT, "
    "amount NUMERIC(14,2), scope TEXT, lotto_name TEXT, draw_date TEXT, note TEXT, credit_added NUMERIC(14,2) DEFAULT 0, "
    "by_user TEXT, created_at TEXT, voided BOOLEAN DEFAULT FALSE)",
    "CREATE INDEX IF NOT EXISTS idx_payments_seller ON Payments (seller)",
    "CREATE TABLE IF NOT EXISTS ActionLog (id SERIAL PRIMARY KEY, at TEXT, username TEXT, role TEXT, action TEXT, target TEXT, amount NUMERIC(14,2), detail TEXT)",
    "CREATE INDEX IF NOT EXISTS idx_actionlog_at ON ActionLog (at)",
    "CREATE INDEX IF NOT EXISTS idx_actionlog_user ON ActionLog (username)",
    "ALTER TABLE Payments ADD COLUMN IF NOT EXISTS method TEXT",
    "ALTER TABLE Payments ADD COLUMN IF NOT EXISTS voided_by TEXT",
    "ALTER TABLE Payments ADD COLUMN IF NOT EXISTS voided_at TEXT",
    "ALTER TABLE Payments ADD COLUMN IF NOT EXISTS void_note TEXT",
    "ALTER TABLE Users ADD COLUMN IF NOT EXISTS dealer_enabled BOOLEAN DEFAULT FALSE",
    "CREATE TABLE IF NOT EXISTS DealerPlans (id SERIAL PRIMARY KEY, dealer TEXT, lotto_name TEXT, draw_date TEXT, plan TEXT, updated_at TEXT)",
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_dealerplans ON DealerPlans (dealer, lotto_name, draw_date)",
    "CREATE TABLE IF NOT EXISTS DealerForwards (id SERIAL PRIMARY KEY, dealer TEXT, bill_no TEXT, lotto_name TEXT, draw_date TEXT, "
    "total_amount NUMERIC(14,2), total_net NUMERIC(14,2), by_user TEXT, created_at TEXT)",
    "CREATE INDEX IF NOT EXISTS ix_dealerforwards_dealer ON DealerForwards (dealer)",
    "CREATE TABLE IF NOT EXISTS DealerBlocked (id SERIAL PRIMARY KEY, dealer TEXT, lotto_name TEXT, draw_date TEXT, num TEXT, status TEXT, UNIQUE (dealer, lotto_name, draw_date, num))",
    "CREATE TABLE IF NOT EXISTS DealerNumCaps (id SERIAL PRIMARY KEY, dealer TEXT, lotto_name TEXT, draw_date TEXT, num TEXT, cap NUMERIC, UNIQUE (dealer, lotto_name, draw_date, num))",
    "CREATE TABLE IF NOT EXISTS UserMailSettings (username TEXT PRIMARY KEY, host TEXT, port INTEGER, security TEXT, smtp_user TEXT, pw_enc TEXT, "
    "from_name TEXT, from_email TEXT, updated_at TEXT)",
    "CREATE TABLE IF NOT EXISTS CreditLedger (id SERIAL PRIMARY KEY, target_type TEXT, target_id INTEGER, delta NUMERIC(14,2), "
    "kind TEXT, bill_no TEXT, note TEXT, by_user TEXT, created_at TEXT)",
    "CREATE INDEX IF NOT EXISTS ix_creditledger_target ON CreditLedger (target_type, target_id)",
    "CREATE TABLE IF NOT EXISTS ChannelSettings (id SERIAL PRIMARY KEY, owner_username TEXT, channel TEXT, webhook_key TEXT, "
    "config TEXT, enabled BOOLEAN DEFAULT TRUE, updated_at TEXT)",
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_channelsettings_owner ON ChannelSettings (owner_username, channel)",
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_channelsettings_key ON ChannelSettings (webhook_key)",
    "CREATE TABLE IF NOT EXISTS ChannelLinks (id SERIAL PRIMARY KEY, channel TEXT, external_id TEXT, owner_username TEXT, "
    "customer_id INTEGER, campaign_id INTEGER, created_at TEXT)",
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_channellinks ON ChannelLinks (channel, external_id, owner_username)",
    "CREATE TABLE IF NOT EXISTS AgentSettlements (id SERIAL PRIMARY KEY, agent_username VARCHAR(100), "
    "target_name VARCHAR(100), amount NUMERIC(12,2), settle_type VARCHAR(20), note TEXT, timestamp TEXT)",
    # เรตแยกหวย: คีย์มาตรฐานคือ target_id ("12" = ลูกค้า, "user_5" = ผู้ใช้); เก็บ customer_id ไว้ให้ระบบหลักเดิมยังทำงานได้
    "CREATE TABLE IF NOT EXISTS CustomerLottoRates (id SERIAL PRIMARY KEY, customer_id INT, "
    "target_type VARCHAR(20), target_id VARCHAR(100), lotto_name VARCHAR(100))",

    # ---- คอลัมน์ของ Users / Customers (ชุดเดียวกัน ชื่อเดียวกัน) ----
    "ALTER TABLE Users ADD COLUMN IF NOT EXISTS parent_user VARCHAR(100)",
    "ALTER TABLE Customers ADD COLUMN IF NOT EXISTS owner_username TEXT",
    *_rate_cols("Users"),
    *_rate_cols("Customers"),
    # ข้อมูลเก่าที่ระบบตัวแทนเคยเก็บไว้ใน parent_username
    "UPDATE Users SET parent_user = parent_username WHERE parent_user IS NULL AND parent_username IS NOT NULL",

    # ---- LotteryCampaigns / BlockedNumbers / DrawResults ----
    "ALTER TABLE LotteryCampaigns ADD COLUMN IF NOT EXISTS close_time TEXT",
    "ALTER TABLE LotteryCampaigns ADD COLUMN IF NOT EXISTS open_time TEXT",
    "ALTER TABLE LotteryCampaigns ALTER COLUMN close_time TYPE TEXT USING close_time::text",
    "ALTER TABLE LotteryCampaigns ADD COLUMN IF NOT EXISTS result_timestamp TEXT",
    "ALTER TABLE BlockedNumbers ADD COLUMN IF NOT EXISTS is_raw BOOLEAN DEFAULT FALSE",
    "ALTER TABLE BlockedNumbers ADD COLUMN IF NOT EXISTS lotto_name TEXT",
    "ALTER TABLE DrawResults ADD COLUMN IF NOT EXISTS lotto_name TEXT",

    # ---- TempDraft: ผูกโพยร่างกับหวย/งวด ----
    "ALTER TABLE TempDraft ADD COLUMN IF NOT EXISTS amt_teng NUMERIC DEFAULT 0",
    "ALTER TABLE TempDraft ADD COLUMN IF NOT EXISTS amt_tod NUMERIC DEFAULT 0",
    "ALTER TABLE TempDraft ADD COLUMN IF NOT EXISTS payout_rate NUMERIC DEFAULT 0",
    "ALTER TABLE TempDraft ADD COLUMN IF NOT EXISTS discount NUMERIC DEFAULT 0",   # หน่วย = บาท (ทั้งสองระบบ)
    "ALTER TABLE TempDraft ADD COLUMN IF NOT EXISTS net NUMERIC DEFAULT 0",
    "ALTER TABLE TempDraft ADD COLUMN IF NOT EXISTS status TEXT DEFAULT 'ปกติ'",
    "ALTER TABLE TempDraft ADD COLUMN IF NOT EXISTS lotto_name TEXT",
    "ALTER TABLE TempDraft ADD COLUMN IF NOT EXISTS draw_date TEXT",
    """DO $$ BEGIN
         IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='tempdraft'
                    AND column_name='customer_id' AND data_type NOT IN ('text','character varying')) THEN
           ALTER TABLE TempDraft ALTER COLUMN customer_id TYPE TEXT USING customer_id::text;
         END IF;
       END $$""",
    # โพยร่างที่ระบบตัวแทนรุ่นเก่าเก็บ customer_id เป็น 'user_5' + type 'Customer' -> แปลงเป็นรูปแบบกลาง
    "UPDATE TempDraft SET customer_type='User', customer_id=SUBSTRING(customer_id FROM 6) "
    "WHERE customer_id LIKE 'user!_%' ESCAPE '!'",

    # ---- Transactions ----
    "ALTER TABLE Transactions ADD COLUMN IF NOT EXISTS lotto_name TEXT",

    # ---- CustomerLottoRates: ทำให้เป็นโครงสร้างเดียวกัน ----
    "ALTER TABLE CustomerLottoRates ADD COLUMN IF NOT EXISTS customer_id INT",
    "ALTER TABLE CustomerLottoRates ADD COLUMN IF NOT EXISTS target_type VARCHAR(20) DEFAULT 'Customer'",
    "ALTER TABLE CustomerLottoRates ADD COLUMN IF NOT EXISTS target_id VARCHAR(100)",
    *_rate_cols("CustomerLottoRates"),
    "ALTER TABLE CustomerLottoRates ALTER COLUMN lotto_name DROP NOT NULL",
    "UPDATE CustomerLottoRates SET target_id = customer_id::text WHERE target_id IS NULL AND customer_id IS NOT NULL",
    "DELETE FROM CustomerLottoRates a USING CustomerLottoRates b "
    "WHERE a.id < b.id AND a.target_id = b.target_id AND a.lotto_name = b.lotto_name",
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_rates_target_lotto ON CustomerLottoRates(target_id, lotto_name)",

    # ---- DrawResults: ระบบหลักใช้ ON CONFLICT (draw_date) จึงต้องมี unique ----
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_drawresults_date ON DrawResults(draw_date)",
    # บัญชีเก่าที่ไม่มี upline จริง (parent_user ว่าง / "-" / ชื่อที่ไม่มีในระบบ) -> ให้เป็นสายตรงของแอดมินคนแรก
    "UPDATE Users SET parent_user = (SELECT username FROM Users WHERE LOWER(role) = 'admin' ORDER BY id LIMIT 1) "
    "WHERE LOWER(role) <> 'admin' AND NOT EXISTS (SELECT 1 FROM Users pp WHERE LOWER(pp.username) = LOWER(Users.parent_user)) "
    "AND EXISTS (SELECT 1 FROM Users WHERE LOWER(role) = 'admin')",
    # ---- ล้างช่องว่าง/อักขระล่องหนที่หัวท้ายชื่อหวยและวันที่งวด (ทำให้เทียบชื่อไม่ตรงข้ามระบบ) — รันซ้ำได้ ----
    "UPDATE LotteryCampaigns SET lotto_name = regexp_replace(lotto_name, '^[[:space:]\\u00a0\\u200b-\\u200d\\ufeff]+|[[:space:]\\u00a0\\u200b-\\u200d\\ufeff]+$', '', 'g'), "
    "draw_date = regexp_replace(draw_date, '^[[:space:]\\u00a0\\u200b-\\u200d\\ufeff]+|[[:space:]\\u00a0\\u200b-\\u200d\\ufeff]+$', '', 'g') "
    "WHERE lotto_name ~ '^[[:space:]\\u00a0\\u200b-\\u200d\\ufeff]|[[:space:]\\u00a0\\u200b-\\u200d\\ufeff]$' "
    "OR draw_date ~ '^[[:space:]\\u00a0\\u200b-\\u200d\\ufeff]|[[:space:]\\u00a0\\u200b-\\u200d\\ufeff]$'",
]


def run_migrations():
    conn = psycopg2.connect(DB_URI)
    try:
        for sql in MIGRATIONS:
            try:
                conn.cursor().execute(sql)
                conn.commit()
            except Exception as e:
                conn.rollback()
                print("migration skipped:", sql[:70].replace("\n", " "), "->", str(e).splitlines()[0])
        _seed_admin(conn)
    finally:
        conn.close()


def _seed_admin(conn):
    u, p = os.environ.get("ADMIN_USERNAME"), os.environ.get("ADMIN_PASSWORD")
    if not (u and p):
        return
    try:
        c = conn.cursor()
        c.execute("SELECT COUNT(*) FROM Users")
        if c.fetchone()[0] == 0:
            c.execute("INSERT INTO Users (username, password, role, parent_user) VALUES (%s,%s,'Admin',NULL)",
                      (u, store_password(p)))
            conn.commit()
            print("สร้างแอดมินเริ่มต้นแล้ว:", u)
    except Exception as e:
        conn.rollback()
        print("seed admin failed:", e)


# ============================================================ ควบคุมความเสี่ยง (วิเคราะห์ยอดซื้อรายเลข แบบเรียลไทม์)

def risk_options(c):
    c.execute("SELECT id, lotto_name, draw_date, status FROM LotteryCampaigns ORDER BY (status='Active') DESC, id DESC LIMIT 60")
    return [{"value": f"c:{r[0]}", "label": f"{clean_name(r[1])} งวด {clean_name(r[2])}" + ("" if r[3] == "Active" else " (ปิดแล้ว)")}
            for r in c.fetchall()]


def risk_data(c, root, f="", show_all=False):
    """วิเคราะห์ความเสี่ยงของงวดหนึ่ง: ถ้าเลขนั้นออก จะต้องจ่ายเท่าไร เทียบกับยอดสุทธิที่รับมา
    ขอบเขต: แอดมินเห็นทั้งระบบ / ผู้ใช้อื่นเห็นเฉพาะยอดของตัวเองและสายงานใต้ตัวเอง
    หมายเหตุ: ผลบน (3 หลัก) และผลล่าง (2 หลัก) ออกแยกกัน จึงรวมกรณีเลวร้ายสุดของสองฝั่ง"""
    me = get_user(c, root)
    if not me:
        return None
    if not (f or "").startswith("c:"):
        opts = risk_options(c)
        f = opts[0]["value"] if opts else ""
    camp = get_campaign(c, int(f[2:])) if f.startswith("c:") and f[2:].isdigit() else None
    if not camp:
        return {"error": "ยังไม่มีงวดหวย", "build": BUILD, "updated": get_thai_time().strftime("%d/%m/%Y %H:%M:%S")}
    where, wargs = _sales_filter(c, f)
    if me["role"] != "Admin":
        where += " AND username = ANY(%s)"
        wargs = (*wargs, get_subtree(c, me["username"]))
    c.execute(f"SELECT num, type, COALESCE(SUM(amount),0), COALESCE(SUM(amount*payout_rate),0), COALESCE(SUM(net),0) "
              f"FROM Transactions WHERE 1=1{where} GROUP BY num, type", wargs)
    rows = c.fetchall()
    half = {n for n, st in get_blocked_map(c, camp["lotto_name"], camp["draw_date"]).items() if st == "จ่ายครึ่ง"}

    items, total_amt, total_net = [], 0.0, 0.0
    # pay = ยอดจ่ายถ้าถูก, amt = ยอดซื้อ  (แยกตามประเภท)
    P = {t: {} for t in ("3ตัวตรง", "2ตัวบน", "2ตัวล่าง", "วิ่งบน", "วิ่งล่าง")}
    A = {t: {} for t in P}
    tod_p, tod_a, tod_pt, tod_at = {}, {}, {}, {}
    for num, t, amt, pay, net in rows:
        n, t = str(num).strip(), str(t).strip()
        amt, pay, net = float(amt), float(pay), float(net)
        is_half = n in half
        if is_half:
            pay /= 2.0
        total_amt += amt
        total_net += net
        items.append({"num": n, "type": t, "amount": amt, "pay": pay, "half": is_half})
        if t == "3ตัวโต๊ด":
            k = "".join(sorted(n))
            tod_p.setdefault(k, {})[n] = tod_p.setdefault(k, {}).get(n, 0) + pay
            tod_a.setdefault(k, {})[n] = tod_a.setdefault(k, {}).get(n, 0) + amt
            tod_pt[k] = tod_pt.get(k, 0) + pay
            tod_at[k] = tod_at.get(k, 0) + amt
        elif t in P:
            P[t][n] = P[t].get(n, 0) + pay
            A[t][n] = A[t].get(n, 0) + amt

    tops = []
    for i in range(1000):
        r = f"{i:03d}"
        k = "".join(sorted(r))
        ds = set(r)
        s3, p3 = A["3ตัวตรง"].get(r, 0), P["3ตัวตรง"].get(r, 0)
        stod, ptod = tod_at.get(k, 0) - tod_a.get(k, {}).get(r, 0), tod_pt.get(k, 0) - tod_p.get(k, {}).get(r, 0)
        s2, p2 = A["2ตัวบน"].get(r[-2:], 0), P["2ตัวบน"].get(r[-2:], 0)
        srun, prun = sum(A["วิ่งบน"].get(d, 0) for d in ds), sum(P["วิ่งบน"].get(d, 0) for d in ds)
        pay = p3 + ptod + p2 + prun
        stake = s3 + stod + s2 + srun
        if pay > 0 or stake > 0 or show_all:
            tops.append({"num": r, "s3": s3, "stod": stod, "s2": s2, "srun": srun, "stake": stake, "pay": pay})
    bots = []
    for i in range(100):
        r = f"{i:02d}"
        ds = set(r)
        s2, p2 = A["2ตัวล่าง"].get(r, 0), P["2ตัวล่าง"].get(r, 0)
        srun, prun = sum(A["วิ่งล่าง"].get(d, 0) for d in ds), sum(P["วิ่งล่าง"].get(d, 0) for d in ds)
        pay, stake = p2 + prun, s2 + srun
        if pay > 0 or stake > 0 or show_all:
            bots.append({"num": r, "s2": s2, "srun": srun, "stake": stake, "pay": pay})
    worst_top = max((x["pay"] for x in tops), default=0.0)
    worst_bot = max((x["pay"] for x in bots), default=0.0)
    items.sort(key=lambda x: (x["num"], x["type"]))
    for lst in (tops, bots, items):
        for x in lst:
            x["level"] = ("high" if x["pay"] > total_net else "mid" if x["pay"] > total_net * 0.5 else "low") if total_net > 0 else \
                         ("high" if x["pay"] > 0 else "low")
    return {"campaign": f"{camp['lotto_name']} งวด {camp['draw_date']}", "value": f, "scope": "ทั้งระบบ" if me["role"] == "Admin" else "สายงานของคุณ",
            "total_amount": total_amt, "total_net": total_net, "worst_top": worst_top, "worst_bot": worst_bot,
            "worst_total": worst_top + worst_bot, "worst_profit": total_net - worst_top - worst_bot,
            "tops": tops, "bots": bots, "items": items[:3000], "count": len(items),
            "build": BUILD, "updated": get_thai_time().strftime("%d/%m/%Y %H:%M:%S")}


_RISK_HTML = """
<style>
.rk-wrap{max-width:1300px;margin:0 auto}
.rk-card{background:#fff;border:1px solid #dee2e6;border-radius:8px;padding:12px;text-align:center}
.rk-card h6{color:#6c757d;font-size:.8rem;margin:0}.rk-card .v{font-size:1.4rem;font-weight:800}
.rk-table th{background:#212529;color:#fff;text-align:center;white-space:nowrap;position:sticky;top:0}.rk-table td{text-align:center;font-variant-numeric:tabular-nums}
.rk-table td.big{font-size:1.1rem;font-weight:800;letter-spacing:1px}
.rk-scroll{max-height:560px;overflow:auto;border:1px solid #dee2e6}
.rk-high{background:#f8d7da}.rk-mid{background:#fff3cd}.rk-over{outline:3px solid #dc3545;outline-offset:-3px}
.rk-live{display:inline-block;width:10px;height:10px;border-radius:50%;background:#198754;margin-right:6px;animation:rkp 1.2s infinite}
@keyframes rkp{50%{opacity:.25}}
</style>
<div class="rk-wrap">
  <div class="d-flex flex-wrap gap-2 align-items-center mb-2">
    <label class="fw-bold">งวด:</label>
    <select id="rk-f" class="form-select form-select-sm" style="max-width:320px">
      {% for o in options %}<option value="{{ o.value }}">{{ o.label }}</option>{% endfor %}
    </select>
    <label class="fw-bold ms-2">เรียงตาม:</label>
    <select id="rk-sort" class="form-select form-select-sm" style="max-width:240px">
      <option value="num">ลำดับเลข (น้อย → มาก)</option>
      <option value="stake">ยอดซื้อ (มาก → น้อย)</option>
      <option value="pay">จ่ายถ้าออก (มาก → น้อย)</option>
    </select>
    <label class="small ms-2">เพดานจ่ายต่อเลข (บาท): <input type="number" id="rk-limit" class="form-control form-control-sm d-inline-block" style="width:120px" min="0" step="1000" placeholder="ไม่กำหนด"></label>
  </div>
  <div class="d-flex flex-wrap gap-3 align-items-center mb-3">
    <label class="small"><input type="checkbox" id="rk-all"> แสดงเลขที่ยังไม่มียอดด้วย</label>
    <label class="small"><input type="checkbox" id="rk-auto" checked> รีเฟรชทุก 5 วินาที</label>
    <button class="btn btn-sm btn-outline-primary" id="rk-now" type="button">🔄 รีเฟรช</button>
    <span class="small text-muted"><span class="rk-live"></span><span id="rk-upd">กำลังโหลด...</span></span>
  </div>
  <div id="rk-alert"></div>
  <div class="row g-2 mb-3" id="rk-cards"></div>
  <div class="alert alert-info py-1 small">💡 "ยอดซื้อ" = เงินของรายการที่จะถูกรางวัลถ้าเลขนั้นออก · "จ่ายถ้าออก" ใช้อัตราจ่ายตอนซื้อ (เลขจ่ายครึ่งหารสอง) · 🔴 จ่ายมากกว่ายอดสุทธิที่รับ · 🟠 เกินครึ่งของยอดสุทธิ · ผลบนและผลล่างออกแยกกัน · {{ scope_note }}</div>
  <ul class="nav nav-tabs mb-2" id="rk-tabs">
    <li class="nav-item"><button class="nav-link active" type="button" data-t="top">🎯 เลขบน 3 ตัว</button></li>
    <li class="nav-item"><button class="nav-link" type="button" data-t="bot">🎯 เลขล่าง 2 ตัว</button></li>
    <li class="nav-item"><button class="nav-link" type="button" data-t="items">🔥 แยกประเภทการซื้อ</button></li>
  </ul>
  <div class="rk-scroll bg-white">
  <table class="table table-sm table-bordered rk-table mb-0"><thead id="rk-head"></thead><tbody id="rk-body"></tbody></table>
  </div>
</div>
<script>
(function(){
var URL0="{{ data_url }}",sel=document.getElementById('rk-f'),lim=document.getElementById('rk-limit'),srt=document.getElementById('rk-sort'),busy=false,tab='top',D=null;
try{lim.value=localStorage.getItem('rk-limit')||'';var sv=localStorage.getItem('rk-sort');if(sv)srt.value=sv;}catch(e){}
function nf(v){return Number(v).toLocaleString('th-TH',{minimumFractionDigits:2,maximumFractionDigits:2});}
function mk(t,c,x){var n=document.createElement(t);if(c)n.className=c;if(x!==undefined)n.textContent=x;return n;}
function limit(){var v=parseFloat(lim.value);return isNaN(v)||v<=0?null:v;}
function icon(l){return l==='high'?'🔴':l==='mid'?'🟠':'🟢';}
function load(){if(busy)return;busy=true;
 fetch(URL0+(URL0.indexOf('?')<0?'?':'&')+'f='+encodeURIComponent(sel.value)+'&all='+(document.getElementById('rk-all').checked?1:0),{credentials:'same-origin'}).then(function(r){if(!r.ok)throw new Error(r.status);return r.json();})
 .then(function(d){busy=false;D=d;draw();}).catch(function(){busy=false;document.getElementById('rk-upd').textContent='โหลดไม่สำเร็จ (จะลองใหม่)';});}
function card(t,v,cls){var c=mk('div','col-6 col-md-3'),b=mk('div','rk-card');b.appendChild(mk('h6','',t));b.appendChild(mk('div','v '+(cls||''),v));c.appendChild(b);return c;}
var COLS={top:[['เลข','num'],['3ตรง','s3'],['โต๊ด','stod'],['2บน','s2'],['วิ่งบน','srun'],['ยอดซื้อรวม','stake'],['จ่ายถ้าออก','pay'],['เทียบยอดสุทธิ','cmp']],
 bot:[['เลข','num'],['2ล่าง','s2'],['วิ่งล่าง','srun'],['ยอดซื้อรวม','stake'],['จ่ายถ้าออก','pay'],['เทียบยอดสุทธิ','cmp']],
 items:[['เลข','num'],['ประเภท','type'],['ยอดซื้อ','amount'],['จ่ายถ้าถูก','pay'],['เทียบยอดสุทธิ','cmp']]};
function sorted(list){var k=srt.value,a=list.slice();
 if(k==='num')a.sort(function(x,y){return x.num<y.num?-1:x.num>y.num?1:(x.type||'')<(y.type||'')?-1:1;});
 else{var f=(tab==='items')?(k==='stake'?'amount':'pay'):k;a.sort(function(x,y){return (y[f]-x[f])||(x.num<y.num?-1:1);});}
 return a;}
function draw(){var d=D;if(!d)return;
 if(d.error){document.getElementById('rk-upd').textContent=d.error;return;}
 if(sel.value!==d.value){sel.value=d.value;}
 var cards=document.getElementById('rk-cards');cards.textContent='';
 cards.appendChild(card('ยอดซื้อรวม',nf(d.total_amount)));cards.appendChild(card('ยอดสุทธิที่รับ',nf(d.total_net)));
 cards.appendChild(card('จ่ายสูงสุดถ้าเลวร้ายสุด',nf(d.worst_total),'text-danger'));
 cards.appendChild(card('กำไร/ขาดทุน กรณีเลวร้ายสุด',nf(d.worst_profit),d.worst_profit<0?'text-danger':'text-success'));
 var L=limit(),al=document.getElementById('rk-alert');al.textContent='';
 var over=d.tops.concat(d.bots).filter(function(x){return L&&x.pay>L;});
 if(d.worst_profit<0||over.length){al.appendChild(mk('div','alert alert-danger fw-bold py-2','⚠️ '+(d.worst_profit<0?'กรณีเลวร้ายสุดจะขาดทุน '+nf(-d.worst_profit)+' บาท ':'')+(over.length?'· มี '+over.length+' เลขที่จ่ายเกินเพดานที่ตั้งไว้ — พิจารณาอั้น/จ่ายครึ่ง':'')));}
 var cols=COLS[tab],head=document.getElementById('rk-head'),body=document.getElementById('rk-body');
 head.textContent='';var hr=mk('tr');cols.forEach(function(c){hr.appendChild(mk('th','',c[0]));});head.appendChild(hr);
 body.textContent='';var list=sorted(tab==='top'?d.tops:tab==='bot'?d.bots:d.items);
 list.forEach(function(x){var tr=mk('tr','rk-'+x.level+(L&&x.pay>L?' rk-over':''));
  cols.forEach(function(c){var k=c[1],td;
   if(k==='num')td=mk('td','big',x.num);else if(k==='type')td=mk('td','',x.type+(x.half?' (ครึ่ง)':''));
   else if(k==='cmp')td=mk('td','',icon(x.level)+' '+nf(d.total_net-x.pay));
   else td=mk('td','',x[k]?nf(x[k]):'-');
   tr.appendChild(td);});body.appendChild(tr);});
 if(!list.length){var tr=mk('tr'),td=mk('td','text-muted py-3','ยังไม่มีข้อมูล');td.colSpan=cols.length;tr.appendChild(td);body.appendChild(tr);}
 document.getElementById('rk-upd').textContent=d.campaign+' · '+d.scope+' · '+list.length+' รายการ · อัปเดต '+d.updated+' · รุ่น '+d.build;}
document.querySelectorAll('#rk-tabs button').forEach(function(b){b.onclick=function(){tab=b.getAttribute('data-t');document.querySelectorAll('#rk-tabs button').forEach(function(x){x.classList.toggle('active',x===b);});draw();};});
srt.onchange=function(){try{localStorage.setItem('rk-sort',srt.value);}catch(e){}draw();};
sel.onchange=load;document.getElementById('rk-all').onchange=load;lim.onchange=function(){try{localStorage.setItem('rk-limit',lim.value);}catch(e){}draw();};
document.getElementById('rk-now').onclick=load;
setInterval(function(){if(document.getElementById('rk-auto').checked&&!document.hidden)load();},5000);load();
})();
</script>
"""


def render_risk(c, data_url, scope_note=""):
    return _Jinja(_RISK_HTML, autoescape=True).render(options=risk_options(c), data_url=data_url, scope_note=scope_note)


# ============================================================ ตรวจสอบรายการซื้อ (กรองตามงวด / ผู้ซื้อ / เลข)

def audit_options(c, me):
    """ตัวเลือกงวดและผู้ซื้อ (ลูกค้า + ผู้ใช้ใต้สายงาน) ตามขอบเขตของผู้ดู"""
    camps = [{"value": o["value"][2:], "label": o["label"]} for o in risk_options(c)]
    if me["role"] == "Admin":
        c.execute("SELECT id, name FROM Customers ORDER BY name LIMIT 1000")
        cust = c.fetchall()
        c.execute("SELECT id, username FROM Users ORDER BY username LIMIT 1000")
        users = c.fetchall()
    else:
        sub = get_subtree(c, me["username"])
        c.execute("SELECT id, name FROM Customers WHERE owner_username = ANY(%s) ORDER BY name LIMIT 1000", (sub,))
        cust = c.fetchall()
        c.execute("SELECT id, username FROM Users WHERE username = ANY(%s) ORDER BY username LIMIT 1000", (sub,))
        users = c.fetchall()
    buyers = [{"value": f"Customer:{i}", "label": f"👤 ลูกค้า: {n}"} for i, n in cust] + \
             [{"value": f"User:{i}", "label": f"🧑‍💼 ผู้ใช้/สายงาน: {n}"} for i, n in users]
    return camps, buyers


def audit_data(c, me, camp_id, buyer="", num="", limit=3000):
    where, wargs = _sales_filter(c, f"c:{int(camp_id)}")
    if me["role"] != "Admin":
        where += " AND username = ANY(%s)"
        wargs = (*wargs, get_subtree(c, me["username"]))
    if buyer:
        try:
            kind, bid = buyer.split(":", 1)
            bid = int(bid)
        except ValueError:
            kind, bid = "", 0
        if kind == "Customer":
            where += " AND customer_type='Customer' AND customer_id=%s"
            wargs = (*wargs, bid)
        elif kind == "User":
            c.execute("SELECT username FROM Users WHERE id=%s", (bid,))
            r = c.fetchone()
            sub = get_subtree(c, r[0]) if r else []
            where += " AND ((customer_type='User' AND customer_id=%s) OR username = ANY(%s))"
            wargs = (*wargs, bid, sub)
    num = (num or "").strip()
    if num:
        where += " AND num = %s"
        wargs = (*wargs, num)
    c.execute(f"SELECT COALESCE(SUM(amount),0), COALESCE(SUM(discount),0), COALESCE(SUM(net),0), COUNT(*), COUNT(DISTINCT bill_no) "
              f"FROM Transactions WHERE 1=1{where}", wargs)
    t = c.fetchone()
    c.execute(f"SELECT timestamp, bill_no, username, customer_name, customer_type, type, num, amount, discount, net, payout_rate "
              f"FROM Transactions WHERE 1=1{where} ORDER BY id DESC LIMIT {int(limit)}", wargs)
    rows = c.fetchall()
    return {"rows": rows, "amount": float(t[0]), "discount": float(t[1]), "net": float(t[2]), "count": t[3], "bills": t[4],
            "truncated": t[3] > len(rows)}


_AUDIT_HTML = """
<div class="card shadow p-3">
  <h3 class="text-primary fw-bold mb-3">{{ title }}</h3>
  <form method="GET" action="{{ action }}" class="row g-2 align-items-end mb-3">
    {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
    <div class="col-md-4"><label class="form-label small fw-bold">งวด</label>
      <select name="camp" class="form-select form-select-sm">{% for o in camps %}<option value="{{ o.value }}" {{ 'selected' if o.value == camp|string }}>{{ o.label }}</option>{% endfor %}</select></div>
    <div class="col-md-4"><label class="form-label small fw-bold">ผู้ซื้อ (ลูกค้า / ผู้ใช้ใต้สายงาน)</label>
      <select name="buyer" class="form-select form-select-sm"><option value="">— ทั้งหมด —</option>{% for o in buyers %}<option value="{{ o.value }}" {{ 'selected' if o.value == buyer }}>{{ o.label }}</option>{% endfor %}</select></div>
    <div class="col-md-2"><label class="form-label small fw-bold">เลข (ไม่บังคับ)</label><input type="text" name="num" value="{{ num }}" class="form-control form-control-sm" maxlength="3"></div>
    <div class="col-md-2"><button class="btn btn-primary btn-sm w-100 fw-bold" type="submit">🔍 แสดงข้อมูล</button></div>
  </form>
  <div class="row g-2 mb-3 text-center">
    <div class="col"><div class="border rounded p-2 bg-light"><div class="small text-muted">บิล</div><b>{{ d.bills }}</b></div></div>
    <div class="col"><div class="border rounded p-2 bg-light"><div class="small text-muted">รายการ</div><b>{{ d.count }}</b></div></div>
    <div class="col"><div class="border rounded p-2 bg-light"><div class="small text-muted">ยอดซื้อ</div><b>{{ "{:,.2f}".format(d.amount) }}</b></div></div>
    <div class="col"><div class="border rounded p-2 bg-light"><div class="small text-muted">ส่วนลด</div><b class="text-danger">{{ "{:,.2f}".format(d.discount) }}</b></div></div>
    <div class="col"><div class="border rounded p-2 bg-light"><div class="small text-muted">ยอดสุทธิ</div><b class="text-success">{{ "{:,.2f}".format(d.net) }}</b></div></div>
  </div>
  {% if d.truncated %}<div class="alert alert-warning py-1 small">แสดง {{ d.rows|length }} รายการล่าสุดจากทั้งหมด {{ d.count }} รายการ — เลือกผู้ซื้อหรือเลขเพื่อดูให้แคบลง (ยอดรวมด้านบนนับครบทั้งหมด)</div>{% endif %}
  <div class="table-responsive" style="max-height:640px">
    <table class="table table-striped table-bordered table-sm text-center align-middle">
      <thead class="table-dark" style="position:sticky;top:0"><tr><th>เวลา</th><th>เลขที่บิล</th><th>ผู้บันทึก</th><th>ผู้ซื้อ</th><th>ประเภท</th><th>เลข</th><th>ยอดซื้อ</th><th>ส่วนลด</th><th>สุทธิ</th><th>อัตราจ่าย</th></tr></thead>
      <tbody>
      {% for r in d.rows %}
        <tr><td><small>{{ r[0] }}</small></td><td><code>{{ r[1] }}</code></td><td><span class="badge bg-secondary">{{ r[2] }}</span></td>
        <td><b>{{ r[3] }}</b> <span class="badge {{ 'bg-primary' if r[4] == 'User' else 'bg-info text-dark' }}">{{ 'สายงาน' if r[4] == 'User' else 'ลูกค้า' }}</span></td>
        <td>{{ r[5] }}</td><td><b class="text-primary">{{ r[6] }}</b></td>
        <td class="text-end">{{ "{:,.2f}".format(r[7] | float) }}</td><td class="text-end text-danger">{{ "{:,.2f}".format(r[8] | float) }}</td>
        <td class="text-end text-success fw-bold">{{ "{:,.2f}".format(r[9] | float) }}</td><td><span class="badge bg-success">{{ r[10] }}</span></td></tr>
      {% else %}<tr><td colspan="10" class="text-muted py-3">ไม่พบรายการตามเงื่อนไขที่เลือก</td></tr>{% endfor %}
      </tbody>
    </table>
  </div>
</div>
"""


def render_audit(c, me, action, hidden, title, camp="", buyer="", num="", draw=""):
    camps, buyers = audit_options(c, me)
    ids = [o["value"] for o in camps]
    if camp not in ids:
        camp = ""
        if draw:   # รองรับลิงก์เดิมที่ส่ง draw = "ชื่อหวย งวด วันที่"
            for o in camps:
                if o["label"].replace(" (ปิดแล้ว)", "") == draw.strip():
                    camp = o["value"]
                    break
        if not camp and ids:
            camp = ids[0]
    d = audit_data(c, me, camp, buyer, num) if camp else {"rows": [], "amount": 0.0, "discount": 0.0, "net": 0.0, "count": 0, "bills": 0, "truncated": False}
    return _Jinja(_AUDIT_HTML, autoescape=True).render(action=action, hidden=hidden, title=title, camps=camps, buyers=buyers,
                                                       camp=camp, buyer=buyer, num=num, d=d)


# ============================================================ ยกเลิกบิล

_TX_COPY = "draw_date, timestamp, username, customer_id, customer_name, customer_type, bill_no, num, type, amount, status, discount, net, payout_rate, lotto_name"


def _result_recorded(c, draw_date):
    c.execute("SELECT 1 FROM DrawResults WHERE (draw_date=%s OR draw_date ILIKE %s) AND COALESCE(prize_1,'')<>'' LIMIT 1",
              (draw_date, f"%{like_escape(draw_date)}%"))
    return bool(c.fetchone())


def _camp_of_tx(c, draw_date, lotto_name):
    c.execute("SELECT id FROM LotteryCampaigns WHERE draw_date=%s OR draw_date ILIKE %s ORDER BY id DESC", (draw_date, f"%{like_escape(draw_date)}%"))
    ids = [r[0] for r in c.fetchall()]
    best = None
    for i in ids:
        camp = get_campaign(c, i)
        if camp and (not lotto_name or _name_key(camp["lotto_name"]) == _name_key(lotto_name)):
            return camp
        best = best or camp
    return best


def bill_cancel_state(c, me, camp, bill_user):
    """(ยกเลิกได้ไหม, เหตุผลถ้าไม่ได้)"""
    if me["role"] != "Admin" and (bill_user or "").lower() != me["username"].lower():
        return False, "ยกเลิกได้เฉพาะบิลที่คุณคีย์เอง"
    if camp and _result_recorded(c, camp["draw_date"]):
        return False, "งวดนี้ออกผลรางวัลแล้ว ยกเลิกไม่ได้"
    if me["role"] != "Admin":
        if not camp:
            return False, "ไม่พบงวดของบิลนี้"
        ok, why = campaign_open(camp)
        if not ok:
            return False, "ปิดรับงวดแล้ว ยกเลิกไม่ได้ (ติดต่อแอดมิน)"
    return True, ""


def cancel_bill(c, me, bill_no, reason=""):
    """ยกเลิกบิล: ย้ายรายการไปเก็บในตาราง CancelledTransactions แล้วลบออกจาก Transactions
    (รายงาน/ยอดขายสด/ความเสี่ยง/ผลรางวัล จึงไม่นับบิลนี้อีก) ต้องระบุเหตุผล และบันทึกทุกครั้ง (รวมครั้งที่ถูกปฏิเสธ) ลง ActionLog
    คืน (ok, ข้อความ)"""
    bill_no = (bill_no or "").strip()
    reason = (reason or "").strip()
    if not bill_no:
        return False, "ไม่ระบุเลขที่บิล"
    if len(reason) < 3:
        return False, "กรุณาระบุเหตุผลการยกเลิกบิล (อย่างน้อย 3 ตัวอักษร)"
    c.execute("SELECT id, draw_date, lotto_name, username, COALESCE(customer_name,''), COALESCE(amount,0), COALESCE(net,0) FROM Transactions WHERE bill_no=%s FOR UPDATE", (bill_no,))
    rows = c.fetchall()
    if not rows:
        return False, "ไม่พบบิลนี้ (อาจถูกยกเลิกไปแล้ว)"
    draw_date, lotto_name, owner, buyer = rows[0][1], rows[0][2], rows[0][3], rows[0][4]
    tot_amt = sum(float(r[5]) for r in rows); tot_net = sum(float(r[6]) for r in rows)
    snap = f"{lotto_name} งวด {draw_date} · ผู้ซื้อ {buyer} · ผู้คีย์ {owner} · {len(rows)} รายการ · ยอด {tot_amt:,.2f} · สุทธิ {tot_net:,.2f}"
    camp = _camp_of_tx(c, draw_date, lotto_name)
    ok, why = bill_cancel_state(c, me, camp, owner)
    if not ok:
        log_action(c, me, "bill_cancel_denied", bill_no, f"{why} | เหตุผลที่ขอ: {reason} | {snap}", tot_net)
        return False, why
    now = get_thai_time().strftime("%Y-%m-%d %H:%M:%S")
    c.execute(f"INSERT INTO CancelledTransactions (orig_id, {_TX_COPY}, cancelled_by, cancelled_at, reason) "
              f"SELECT id, {_TX_COPY}, %s, %s, %s FROM Transactions WHERE bill_no=%s AND draw_date=%s",
              (me["username"], now, reason[:200], bill_no, draw_date))
    c.execute("DELETE FROM Transactions WHERE bill_no=%s AND draw_date=%s", (bill_no, draw_date))
    credit_refund(c, bill_no, me["username"])
    log_action(c, me, "bill_cancel", bill_no, f"เหตุผล: {reason} | {snap}", tot_net)
    return True, f"ยกเลิกบิล {bill_no} เรียบร้อย ({len(rows)} รายการ)"


# ============================================================ บันทึกการกระทำ (ActionLog) + รายงาน

ACTION_LABELS = {
    "bill_create": "ออกบิล", "bill_cancel": "ยกเลิกบิล", "bill_cancel_denied": "ขอยกเลิกบิล (ถูกปฏิเสธ)", "dealer_forward": "ตัดส่งเจ้ามือใหญ่",
    "pay_receive": "รับชำระ", "pay_pay": "จ่ายเงิน", "pay_void": "ยกเลิกรายการรับ/จ่าย", "pay_clear": "เคลียร์ยอด",
}


def log_action(c, who, action, target="", detail="", amount=None):
    """บันทึกการกระทำ (ใช้ธุรกรรมเดียวกับงานหลัก: ถ้างานหลักย้อนกลับ log ก็ย้อนกลับด้วย)  who = dict ผู้ใช้ หรือ username"""
    try:
        uname = who["username"] if isinstance(who, dict) else str(who or "")
        role = who.get("role", "") if isinstance(who, dict) else ""
        c.execute("INSERT INTO ActionLog (at, username, role, action, target, amount, detail) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                  (get_thai_time().strftime("%Y-%m-%d %H:%M:%S"), uname, role, action, str(target or "")[:80],
                   None if amount is None else round(float(amount), 2), str(detail or "")[:1000]))
    except Exception as e:                      # log พังต้องไม่ทำให้งานหลักล้ม
        print("log_action error:", e)


def action_log_rows(c, me, flt, limit=1000):
    """แอดมินเห็นทุกคน, ผู้ใช้อื่นเห็นเฉพาะของตัวเอง  flt: d1,d2 (YYYY-MM-DD), user, action, q"""
    where, args = [], []
    if me["role"] != "Admin":
        where.append("LOWER(username)=LOWER(%s)"); args.append(me["username"])
    elif flt.get("user"):
        where.append("LOWER(username)=LOWER(%s)"); args.append(flt["user"])
    if flt.get("action"):
        where.append("action=%s"); args.append(flt["action"])
    if flt.get("d1"):
        where.append("at >= %s"); args.append(flt["d1"] + " 00:00:00")
    if flt.get("d2"):
        where.append("at <= %s"); args.append(flt["d2"] + " 23:59:59")
    if flt.get("q"):
        where.append("(target ILIKE %s OR detail ILIKE %s)"); args += [f"%{like_escape(flt['q'])}%"] * 2
    w = (" WHERE " + " AND ".join(where)) if where else ""
    c.execute(f"SELECT id, at, username, role, action, target, amount, detail FROM ActionLog{w} ORDER BY id DESC LIMIT {int(limit)}", tuple(args))
    return [dict(id=r[0], at=r[1], user=r[2], role=r[3], action=r[4], label=ACTION_LABELS.get(r[4], r[4]), target=r[5] or "",
                 amount=(None if r[6] is None else float(r[6])), detail=r[7] or "") for r in c.fetchall()]


def action_log_csv(c, me, flt):
    s = io.StringIO()
    w = csv.writer(s)
    w.writerow(["เลขที่", "เวลา", "ผู้ใช้", "สิทธิ์", "การกระทำ", "อ้างอิง", "จำนวนเงิน", "รายละเอียด"])
    for r in action_log_rows(c, me, flt, 20000):
        w.writerow([r["id"], r["at"], r["user"], r["role"], r["label"], r["target"], "" if r["amount"] is None else r["amount"], r["detail"]])
    return ("\ufeff" + s.getvalue()).encode("utf-8")


_LOG_HTML = """
<div class="container-fluid my-3" style="max-width:1250px">
  <div class="d-flex flex-wrap justify-content-between align-items-center mb-2">
    <h3 class="fw-bold text-primary mb-0">📋 รายงานบันทึกการกระทำ</h3>
    <div class="d-flex gap-2"><a class="btn btn-sm btn-outline-secondary" href="{{ export_url }}">⬇️ ส่งออก CSV</a>
      <a class="btn btn-sm btn-outline-danger" href="{{ cancel_url }}">🗑️ ไปหน้ายกเลิกบิล</a></div>
  </div>
  <div class="small text-muted mb-2">{{ 'แสดงการกระทำของทุกผู้ใช้ (แอดมิน)' if is_admin else 'แสดงเฉพาะการกระทำของคุณ' }} · บันทึกอัตโนมัติ: ออกบิล, ยกเลิกบิล (รวมที่ถูกปฏิเสธ), รับ/จ่าย/เคลียร์ยอด, ยกเลิกรายการรับ/จ่าย, ตัดส่งเจ้ามือ · ลบ/แก้ไขไม่ได้</div>
  <form method="GET" action="{{ page }}" class="card card-body shadow-sm mb-3"><div class="row g-2 align-items-end">
    {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
    <div class="col-md-2"><label class="form-label small mb-0">ตั้งแต่วันที่</label><input type="date" name="d1" value="{{ flt.d1 }}" class="form-control form-control-sm"></div>
    <div class="col-md-2"><label class="form-label small mb-0">ถึงวันที่</label><input type="date" name="d2" value="{{ flt.d2 }}" class="form-control form-control-sm"></div>
    {% if is_admin %}<div class="col-md-2"><label class="form-label small mb-0">ผู้ใช้</label><input name="user_f" value="{{ flt.user }}" class="form-control form-control-sm"></div>{% endif %}
    <div class="col-md-2"><label class="form-label small mb-0">การกระทำ</label><select name="action" class="form-select form-select-sm"><option value="">ทั้งหมด</option>
      {% for k, v in labels.items() %}<option value="{{ k }}" {{ 'selected' if flt.action == k }}>{{ v }}</option>{% endfor %}</select></div>
    <div class="col-md-3"><label class="form-label small mb-0">ค้นหา (เลขบิล/รายละเอียด)</label><input name="q" value="{{ flt.q }}" class="form-control form-control-sm"></div>
    <div class="col-md-1 d-grid"><button class="btn btn-primary btn-sm">กรอง</button></div></div></form>
  <div class="row text-center g-2 mb-2">
    {% for lab, n, amt in summary %}<div class="col-6 col-md"><div class="border rounded p-2 bg-white small">{{ lab }}<br><b class="fs-5">{{ n }}</b> รายการ{% if amt is not none %}<br><span class="text-muted">{{ "{:,.2f}".format(amt) }} บาท</span>{% endif %}</div></div>{% endfor %}
  </div>
  <div class="table-responsive"><table class="table table-sm table-bordered align-middle bg-white">
    <thead class="table-dark"><tr><th>#</th><th>เวลา</th><th>ผู้ใช้</th><th>การกระทำ</th><th>อ้างอิง</th><th class="text-end">จำนวนเงิน</th><th>รายละเอียด</th></tr></thead>
    <tbody>{% for r in rows %}<tr class="{{ 'table-danger' if r.action in ('bill_cancel', 'bill_cancel_denied', 'pay_void') }}"><td>{{ r.id }}</td><td class="text-nowrap">{{ r.at }}</td><td>{{ r.user }}</td>
      <td><span class="badge bg-secondary">{{ r.label }}</span></td><td><code>{{ r.target }}</code></td><td class="text-end">{{ "{:,.2f}".format(r.amount) if r.amount is not none else '-' }}</td><td class="small">{{ r.detail }}</td></tr>
    {% else %}<tr><td colspan="7" class="text-muted text-center py-3">ไม่พบรายการ</td></tr>{% endfor %}</tbody></table></div>
  <div class="small text-muted">แสดงล่าสุดไม่เกิน {{ rows|length }} รายการ (CSV ส่งออกได้สูงสุด 20,000)</div>
</div>
"""


def render_action_log(c, me, page, hidden, flt, export_url, cancel_url):
    flt = {k: str((flt or {}).get(k, "") or "") for k in ("d1", "d2", "user", "action", "q")}
    rows = action_log_rows(c, me, flt)
    summ = {}
    for r in rows:
        n, a = summ.get(r["action"], (0, 0.0))
        summ[r["action"]] = (n + 1, a + (r["amount"] or 0))
    summary = [(ACTION_LABELS.get(k, k), v[0], v[1] if k.startswith(("bill", "pay")) else None) for k, v in summ.items()]
    return _Jinja(_LOG_HTML, autoescape=True).render(rows=rows, flt=flt, labels=ACTION_LABELS, summary=summary, is_admin=me["role"] == "Admin",
                                                    page=page, hidden=hidden, export_url=export_url, cancel_url=cancel_url)


def list_bills(c, me, camp_id, limit=200):
    where, wargs = _sales_filter(c, f"c:{int(camp_id)}")
    if me["role"] != "Admin":
        where += " AND LOWER(username)=LOWER(%s)"
        wargs = (*wargs, me["username"])
    c.execute(f"SELECT bill_no, MAX(timestamp), MAX(username), MAX(customer_name), MAX(customer_type), COUNT(*), "
              f"COALESCE(SUM(amount),0), COALESCE(SUM(net),0) FROM Transactions WHERE bill_no IS NOT NULL{where} "
              f"GROUP BY bill_no ORDER BY MAX(id) DESC LIMIT {int(limit)}", wargs)
    return c.fetchall()


_CANCEL_HTML = """
<div class="card shadow p-3">
  <h3 class="text-danger fw-bold mb-1">🗑️ ยกเลิกบิล</h3>
  <div class="mb-2"><a class="btn btn-sm btn-outline-primary" href="{{ log_url }}">📋 รายงานบันทึกการกระทำ</a></div>
  <div class="text-muted mb-2">{{ camp_label }} · {{ 'แอดมินยกเลิกได้ทุกบิลจนกว่าจะออกผล' if is_admin else 'ยกเลิกได้เฉพาะบิลที่คุณคีย์เอง ขณะที่งวดยังเปิดรับ' }}</div>
  {% if blocked_reason %}<div class="alert alert-warning py-2">{{ blocked_reason }}</div>{% endif %}
  <input type="text" id="cb-q" class="form-control form-control-sm mb-2" placeholder="🔍 ค้นหาเลขที่บิล / ชื่อผู้ซื้อ" style="max-width:320px">
  <div class="table-responsive" style="max-height:620px">
  <table class="table table-sm table-bordered table-striped text-center align-middle" id="cb-t">
    <thead class="table-dark" style="position:sticky;top:0"><tr><th>เวลา</th><th>เลขที่บิล</th><th>ผู้บันทึก</th><th>ผู้ซื้อ</th><th>รายการ</th><th>ยอดซื้อ</th><th>สุทธิ</th><th>จัดการ</th></tr></thead>
    <tbody>
    {% for b in bills %}
      <tr><td><small>{{ b.time }}</small></td><td><details><summary><code>{{ b.bill_no }}</code></summary><div class="small text-start" style="min-width:220px">{% for x in b.lines %}{{ x[0] }} · {{ x[1] }} · {{ "{:,.0f}".format(x[2]) }}<br>{% endfor %}</div></details></td><td>{{ b.user }}</td><td><b>{{ b.buyer }}</b></td>
      <td>{{ b.n }}</td><td class="text-end">{{ "{:,.2f}".format(b.amount) }}</td><td class="text-end">{{ "{:,.2f}".format(b.net) }}</td>
      <td>{% if b.can %}
        <form method="POST" action="{{ action }}" class="d-flex gap-1 justify-content-center" onsubmit="return confirm('ยืนยันยกเลิกบิล {{ b.bill_no }} ? การยกเลิกจะนำรายการทั้งบิลออกจากยอดขาย');">
          {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
          <input type="hidden" name="bill_no" value="{{ b.bill_no }}">
          <input type="text" name="reason" class="form-control form-control-sm" placeholder="เหตุผล (จำเป็น)" style="width:170px" minlength="3" maxlength="200" required>
          <button class="btn btn-danger btn-sm fw-bold" type="submit">ยกเลิกบิล</button>
        </form>
      {% else %}<small class="text-muted">{{ b.why }}</small>{% endif %}</td></tr>
    {% else %}<tr><td colspan="8" class="text-muted py-3">ยังไม่มีบิลในงวดนี้</td></tr>{% endfor %}
    </tbody>
  </table></div>
  <h5 class="fw-bold mt-4">🧾 บิลที่ยกเลิกแล้วในงวดนี้ ({{ cancelled|length }})</h5>
  <div class="table-responsive"><table class="table table-sm table-bordered text-center align-middle">
    <thead class="table-light"><tr><th>เลขที่บิล</th><th>ผู้ซื้อ</th><th>รายการ</th><th>ยอดซื้อ</th><th>สุทธิ</th><th>ยกเลิกโดย</th><th>เวลา</th><th>เหตุผล</th></tr></thead>
    <tbody>{% for x in cancelled %}<tr><td><code>{{ x.bill_no }}</code></td><td>{{ x.buyer }}</td><td>{{ x.n }}</td><td class="text-end">{{ "{:,.2f}".format(x.amount) }}</td><td class="text-end">{{ "{:,.2f}".format(x.net) }}</td><td>{{ x.by }}</td><td><small>{{ x.at }}</small></td><td class="text-start small">{{ x.reason }}</td></tr>
    {% else %}<tr><td colspan="8" class="text-muted">ยังไม่มีบิลที่ถูกยกเลิก</td></tr>{% endfor %}</tbody></table></div>
</div>
<script>
document.getElementById('cb-q').oninput=function(){var q=this.value.toLowerCase();
 document.querySelectorAll('#cb-t tbody tr').forEach(function(r){r.style.display=r.textContent.toLowerCase().indexOf(q)<0?'none':'';});};
</script>
"""


def render_cancel_bills(c, me, camp, action, hidden, log_url="#"):
    bills, blocked_reason = [], ""
    rows = list_bills(c, me, camp["id"])
    items = {}
    if rows:
        c.execute("SELECT bill_no, num, type, COALESCE(amount,0) FROM Transactions WHERE draw_date=%s AND bill_no = ANY(%s) ORDER BY id LIMIT 6000",
                  (camp["draw_date"], [r[0] for r in rows]))
        for bn, n, t, a in c.fetchall():
            items.setdefault(bn, []).append((n, t, float(a)))
    for r in rows:
        ok, why = bill_cancel_state(c, me, camp, r[2])
        bills.append({"bill_no": r[0], "time": r[1], "user": r[2], "buyer": r[3], "n": r[5],
                      "amount": float(r[6]), "net": float(r[7]), "can": ok, "why": why, "lines": items.get(r[0], [])})
    if bills and not any(b["can"] for b in bills):
        blocked_reason = bills[0]["why"]
    w, a = "", [camp["draw_date"], camp["lotto_name"]]
    if me["role"] != "Admin":
        w = " AND LOWER(username)=LOWER(%s)"; a.append(me["username"])
    c.execute("SELECT bill_no, MAX(customer_name), COUNT(*), COALESCE(SUM(amount),0), COALESCE(SUM(net),0), MAX(cancelled_by), MAX(cancelled_at), MAX(COALESCE(reason,'')) "
              f"FROM CancelledTransactions WHERE draw_date=%s AND lotto_name=%s{w} GROUP BY bill_no ORDER BY MAX(cancelled_at) DESC LIMIT 200", tuple(a))
    cancelled = [dict(bill_no=r[0], buyer=r[1], n=r[2], amount=float(r[3]), net=float(r[4]), by=r[5], at=r[6], reason=r[7]) for r in c.fetchall()]
    return _Jinja(_CANCEL_HTML, autoescape=True).render(bills=bills, action=action, hidden=hidden, is_admin=me["role"] == "Admin", cancelled=cancelled, log_url=log_url,
                                                        camp_label=f"{camp['lotto_name']} งวด {camp['draw_date']}", blocked_reason=blocked_reason)


# ============================================================ คีย์ด่วน (ต่อเนื่อง / วางโพย) + โพยร่างแบบ 6 คอลัมน์

TOP_TYPES = ("3ตัวตรง", "2ตัวบน", "วิ่งบน")
_AMT = r"\d+(?:\.\d+)?"


def parse_quick(text):
    """แปลงข้อความคีย์ด่วนเป็นรายการ [(เลข, ยอดบน, ยอดล่าง)]
    รูปแบบ:  เลข=บน*ล่าง   คั่นด้วย , หรือขึ้นบรรทัดใหม่   เลขหลายตัวยอดเท่ากัน:  14,41=10*10
    ใส่ 0 ในตำแหน่งที่ไม่ซื้อ  เช่น 456=0*50   (ใส่ยอดเดียว 123=100 = ซื้อฝั่งบนอย่างเดียว)
    คืน (entries, errors)"""
    s = (text or "").replace("＝", "=").replace("＊", "*").replace("×", "*")
    s = re.sub(r"(?<=\d)\s*[xX]\s*(?=\d)", "*", s)
    s = re.sub(r"\s*=\s*", "=", s)
    s = re.sub(r"\s*\*\s*", "*", s)
    entries, errors, pending = [], [], []
    for tok in [t for t in re.split(r"[,\s;]+", s) if t]:
        if "=" not in tok:
            pending.append(tok)
            continue
        left, right = tok.split("=", 1)
        if left:
            pending.append(left)
        m = re.fullmatch(rf"({_AMT})(?:\*({_AMT}))?", right)
        if not pending:
            errors.append(f"'{tok}' ไม่มีเลขที่จะซื้อ")
            continue
        if not m:
            errors.append(f"ยอดซื้อไม่ถูกต้อง: '{right}' (ต้องเป็น บน*ล่าง เช่น 10*20)")
            pending = []
            continue
        top, bot = float(m.group(1)), float(m.group(2) or 0)
        for n in pending:
            if not re.fullmatch(r"\d{1,3}", n):
                errors.append(f"เลขไม่ถูกต้อง: '{n}' (ต้องเป็นตัวเลข 1-3 หลัก)")
            elif top <= 0 and bot <= 0:
                errors.append(f"เลข {n} ไม่มียอดซื้อ (บนและล่างเป็น 0)")
            else:
                entries.append((n, top, bot))
        pending = []
    if pending:
        errors.append("เลขที่ไม่มียอดซื้อ (ลืมใส่ =ยอด): " + ", ".join(pending[:20]))
    return entries, errors


def make_draft_rows(rates, blocked, entries, username, t_type, t_id, camp, max_amount=1_000_000):
    """สร้างแถว TempDraft จาก [(เลข, บน, ล่าง)]  คืน (rows, rejected, invalid)"""
    rows, rejected, invalid = [], [], []
    for n, top, bot in entries:
        if not re.fullmatch(r"\d{1,3}", n) or not (0 <= top <= max_amount and 0 <= bot <= max_amount):
            invalid.append(n)
            continue
        st = blocked.get(n, "ปกติ")
        if st == "ปิดรับ":
            rejected.append(n)
            continue
        for amt, (ptype, pay_key, kind) in zip((top, bot), PLAYS[len(n)]):
            if amt <= 0:
                continue
            disc_amt = round(amt * disc_pct(rates, kind) / 100.0, 2)
            rows.append((username, str(t_id), t_type, n, amt, ptype, rates[pay_key], disc_amt, round(amt - disc_amt, 2),
                         st, camp["lotto_name"], camp["draw_date"]))
    return rows, rejected, invalid


def group_draft(drafts):
    """TempDraft (id,num,amt,status,type,payout_rate,discount,net) -> แถวต่อ 'เลข' (บน/3ตรง | ล่าง/โต๊ด)
    rate ที่แสดงเป็น 'อัตราจ่ายจริง' (เลขจ่ายครึ่งแสดงครึ่งหนึ่ง)"""
    order, g = [], {}
    for d in drafts:
        n = d[1]
        if n not in g:
            g[n] = {"num": n, "ids": [], "top": 0.0, "bot": 0.0, "top_rate": None, "bot_rate": None,
                    "disc": 0.0, "net": 0.0, "status": d[3] or "ปกติ"}
            order.append(n)
        r = g[n]
        r["ids"].append(d[0])
        slot = "top" if d[4] in TOP_TYPES else "bot"
        r[slot] += float(d[2] or 0)
        rate = float(d[5] or 0)
        r[slot + "_rate"] = rate / 2.0 if (d[3] or "ปกติ") != "ปกติ" else rate
        r["disc"] += float(d[6] or 0)
        r["net"] += float(d[7] or 0)
    rows = [g[n] for n in order]
    for r in rows:
        r["total"] = r["top"] + r["bot"]
        r["ids_csv"] = ",".join(str(i) for i in r["ids"])
    tot = {"top": sum(r["top"] for r in rows), "bot": sum(r["bot"] for r in rows),
           "amt": sum(r["total"] for r in rows), "disc": sum(r["disc"] for r in rows), "net": sum(r["net"] for r in rows)}
    return rows, tot


# ============================================================ ระบบเครดิต

def _acct_table(kind):
    return "Users" if kind == "User" else "Customers"


def credit_enabled(c, kind, tid):
    c.execute(f"SELECT COALESCE(credit_enabled, FALSE) FROM {_acct_table(kind)} WHERE id=%s", (tid,))
    r = c.fetchone()
    return bool(r and r[0])


def credit_balance(c, kind, tid):
    c.execute("SELECT COALESCE(SUM(delta),0) FROM CreditLedger WHERE target_type=%s AND target_id=%s", (kind, tid))
    return float(c.fetchone()[0] or 0)


def credit_account(c, t_type, t_id, me):
    """บัญชีเครดิตที่ต้องตัดเมื่อออกบิล: ผู้ซื้อ (ถ้าเปิดเครดิตไว้) ไม่เช่นนั้นผู้บันทึก (ตัวแทน) ถ้าเปิดเครดิตไว้ ไม่มีก็ไม่ตัด"""
    if credit_enabled(c, t_type, t_id):
        return (t_type, t_id)
    if me and credit_enabled(c, "User", me["id"]):
        return ("User", me["id"])
    return None


def _ledger(c, kind, tid, delta, ltype, bill_no, note, by):
    c.execute("INSERT INTO CreditLedger (target_type, target_id, delta, kind, bill_no, note, by_user, created_at) "
              "VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
              (kind, tid, round(float(delta), 2), ltype, bill_no, (note or "")[:200], by, get_thai_time().strftime("%Y-%m-%d %H:%M:%S")))


def credit_charge(c, acct, amount, bill_no, by):
    """ตัดเครดิตตอนออกบิล (ล็อกแถวบัญชีกันตัดซ้อน)  คืน (ok, ข้อความ)"""
    kind, tid = acct
    c.execute(f"SELECT 1 FROM {_acct_table(kind)} WHERE id=%s FOR UPDATE", (tid,))
    bal = credit_balance(c, kind, tid)
    if bal + 1e-9 < amount:
        return False, f"เครดิตไม่พอ (คงเหลือ {bal:,.2f} บาท ต้องใช้ {amount:,.2f} บาท) กรุณาติดต่อแอดมินเพื่อเพิ่มเครดิต"
    _ledger(c, kind, tid, -amount, "purchase", bill_no, "ซื้อโพย", by)
    return True, ""


def credit_refund(c, bill_no, by):
    """คืนเครดิตเมื่อยกเลิกบิล (คืนครั้งเดียวต่อบิล)"""
    c.execute("SELECT target_type, target_id, SUM(delta) FROM CreditLedger WHERE bill_no=%s AND kind IN ('purchase','refund') "
              "GROUP BY target_type, target_id", (bill_no,))
    for kind, tid, net in c.fetchall():
        if float(net or 0) < 0:
            _ledger(c, kind, tid, -float(net), "refund", bill_no, "ยกเลิกบิล", by)


def _in_my_line(c, me, kind, tid):
    """บัญชีนี้อยู่ใต้สายงานของ me (ทุกชั้น, ไม่รวมตัวเอง) หรือไม่  ผู้ใช้=อยู่ใน subtree  ลูกค้า=เจ้าของอยู่ใน subtree"""
    names = {n.lower() for n in get_subtree(c, me["username"])}
    if kind == "User":
        c.execute("SELECT username FROM Users WHERE id=%s", (tid,))
        r = c.fetchone()
        return bool(r) and r[0].lower() in names and tid != me["id"]
    c.execute("SELECT owner_username FROM Customers WHERE id=%s", (tid,))
    r = c.fetchone()
    return bool(r) and (r[0] or "").lower() in names


def credit_adjust(c, me, target, op, amount=0.0, note=""):
    """จัดการเครดิต  target='User:5' | 'Customer:3'  คืน (ok, ข้อความ)
    แอดมิน: allocate(สร้างเครดิตใหม่)/deduct/clear/enable/disable ได้กับทุกบัญชี
    ผู้ใช้ทุกระดับ: transfer (แบ่งเครดิตของตัวเองให้ผู้ใช้/ลูกค้าใต้สายงานทุกชั้น ไม่เกินยอดคงเหลือของตัวเอง)
                  reclaim  (ดึงคืนจากใต้สายงาน ไม่เกินยอดคงเหลือของผู้ถูกดึง)"""
    is_admin = me["role"] == "Admin"
    try:
        kind, tid = target.split(":", 1)
        tid = int(tid)
        assert kind in ("User", "Customer")
    except (ValueError, AssertionError):
        return False, "ข้อมูลบัญชีไม่ถูกต้อง"
    name = get_target_name(c, kind, tid)
    if name is None:
        return False, "ไม่พบบัญชีนี้"
    if op in ("transfer", "reclaim"):
        if kind == "User" and tid == me["id"]:
            return False, "ไม่สามารถโอนให้ตัวเองได้"
        if not _in_my_line(c, me, kind, tid):
            return False, "โอน/ดึงเครดิตได้เฉพาะบัญชีที่อยู่ใต้สายงานของคุณเท่านั้น"
        amount = round(float(amount or 0), 2)
        if amount <= 0 or amount > 1e9:
            return False, "จำนวนเงินต้องมากกว่า 0"
        # ล็อกสองบัญชีตามลำดับคงที่ กันโอนสวนกันแล้วค้าง/ยอดเพี้ยน
        for k, i in sorted([("User", me["id"]), (kind, tid)]):
            c.execute(f"SELECT 1 FROM {_acct_table(k)} WHERE id=%s FOR UPDATE", (i,))
        my = ("User", me["id"])
        src, dst = (my, (kind, tid)) if op == "transfer" else ((kind, tid), my)
        have = credit_balance(c, *src)
        if have + 1e-9 < amount:
            who = "เครดิตคงเหลือของคุณ" if op == "transfer" else f"เครดิตคงเหลือของ {name} "
            return False, f"{who}ไม่พอ (คงเหลือ {have:,.2f} บาท ต้องการ {amount:,.2f} บาท)"
        out_k, in_k = ("transfer_out", "transfer_in") if op == "transfer" else ("reclaim_out", "reclaim_in")
        who_me = me["username"]
        _ledger(c, src[0], src[1], -amount, out_k, None, note or (f"โอนให้ {name}" if op == "transfer" else f"{who_me} ดึงคืน"), who_me)
        _ledger(c, dst[0], dst[1], amount, in_k, None, note or (f"รับจาก {who_me}" if op == "transfer" else f"ดึงคืนจาก {name}"), who_me)
        c.execute(f"UPDATE {_acct_table(dst[0])} SET credit_enabled=TRUE WHERE id=%s", (dst[1],))
        return True, (f"โอนเครดิต {amount:,.2f} ให้ {name} แล้ว (คงเหลือของคุณ {credit_balance(c, *my):,.2f})" if op == "transfer"
                      else f"ดึงเครดิตคืน {amount:,.2f} จาก {name} แล้ว (คงเหลือของคุณ {credit_balance(c, *my):,.2f})")
    if not is_admin:
        return False, "คำสั่งนี้สำหรับแอดมินเท่านั้น (ผู้ใช้ทั่วไปแบ่งเครดิตให้สายงานตัวเองได้)"
    if op in ("enable", "disable"):
        c.execute(f"UPDATE {_acct_table(kind)} SET credit_enabled=%s WHERE id=%s", (op == "enable", tid))
        return True, f"{'เปิด' if op == 'enable' else 'ปิด'}ระบบเครดิตของ {name} แล้ว"
    c.execute(f"SELECT 1 FROM {_acct_table(kind)} WHERE id=%s FOR UPDATE", (tid,))
    if op == "clear":
        bal = credit_balance(c, kind, tid)
        if abs(bal) < 0.005:
            return False, "ยอดเป็น 0 อยู่แล้ว"
        _ledger(c, kind, tid, -bal, "settle", None, note or "เคลียร์ยอด", me["username"])
        return True, f"เคลียร์ยอดของ {name} (ปรับ {-bal:+,.2f})"
    amount = float(amount or 0)
    if amount <= 0 or amount > 1e9:
        return False, "จำนวนเงินต้องมากกว่า 0"
    if op == "allocate":
        c.execute(f"UPDATE {_acct_table(kind)} SET credit_enabled=TRUE WHERE id=%s", (tid,))
        _ledger(c, kind, tid, amount, "allocate", None, note or "จัดสรรเครดิต", me["username"])
        return True, f"จัดสรรเครดิต {amount:,.2f} ให้ {name} แล้ว"
    if op == "deduct":
        _ledger(c, kind, tid, -amount, "adjust", None, note or "หัก/ปรับยอด", me["username"])
        return True, f"หักเครดิต {amount:,.2f} จาก {name} แล้ว"
    return False, "คำสั่งไม่ถูกต้อง"


_CREDIT_HTML = """
<div class="card shadow p-3">
  <h3 class="fw-bold text-primary mb-1">💳 ระบบเครดิต</h3>
  <div class="text-muted small mb-3">{% if is_admin %}แอดมินจัดสรรเครดิตให้ผู้ใช้/ตัวแทน/ลูกค้า — เมื่อออกบิลระบบจะตัดเครดิตของผู้ซื้อ (ถ้าผู้ซื้อไม่ได้เปิดเครดิต จะตัดจากเครดิตของผู้บันทึกที่เปิดเครดิตไว้) ถ้าไม่พอจะออกบิลไม่ได้ · ยกเลิกบิลจะคืนเครดิตให้อัตโนมัติ{% else %}คุณแบ่งเครดิต "ของตัวเอง" ให้ผู้ใช้/ลูกค้าใต้สายงานได้ทุกชั้น ภายใต้ยอดคงเหลือของคุณเท่านั้น (เครดิตตั้งต้นมาจากแอดมิน) · ดึงคืนได้ไม่เกินยอดคงเหลือของผู้ถูกดึง{% endif %}</div>
  {% if not is_admin %}<div class="alert alert-success d-flex justify-content-between align-items-center py-2"><span>💳 เครดิตคงเหลือของคุณ ({{ me_name }})</span><b class="fs-4">{{ "{:,.2f}".format(my_balance) }} บาท</b></div>{% endif %}
  <input type="text" id="cr-q" class="form-control form-control-sm mb-2" placeholder="🔍 ค้นหาชื่อ" style="max-width:280px">
  <div class="table-responsive">
  <table class="table table-sm table-bordered align-middle text-center" id="cr-t">
    <thead class="table-dark"><tr><th>ชื่อ</th><th>ประเภท</th><th>ระบบเครดิต</th><th>คงเหลือ</th><th>ซื้อไปแล้ว</th><th style="min-width:{{ 420 if is_admin else 330 }}px">จัดการ</th></tr></thead>
    <tbody>
    {% for a in accts %}
      <tr><td class="text-start"><b>{{ a.name }}</b></td><td>{{ 'ผู้ใช้/ตัวแทน' if a.kind == 'User' else 'ลูกค้า' }}</td>
      <td>{% if a.enabled %}<span class="badge bg-success">เปิด</span>{% else %}<span class="badge bg-secondary">ปิด</span>{% endif %}</td>
      <td class="fw-bold {{ 'text-danger' if a.balance < 0 else 'text-success' }}">{{ "{:,.2f}".format(a.balance) }}</td>
      <td>{{ "{:,.2f}".format(a.used) }}</td>
      {% if is_admin %}<td>
        <form method="POST" action="{{ action }}" class="d-flex flex-wrap gap-1 justify-content-center">
          {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
          <input type="hidden" name="target" value="{{ a.kind }}:{{ a.id }}">
          <input type="number" name="amount" step="0.01" min="0" class="form-control form-control-sm" placeholder="จำนวนเงิน" style="width:110px">
          <input type="text" name="note" class="form-control form-control-sm" placeholder="หมายเหตุ" style="width:120px" maxlength="200">
          <button name="op" value="allocate" class="btn btn-success btn-sm">➕ จัดสรร/เติม</button>
          <button name="op" value="deduct" class="btn btn-warning btn-sm">➖ หัก</button>
          <button name="op" value="clear" class="btn btn-outline-dark btn-sm" onclick="return confirm('เคลียร์ยอดของ {{ a.name }} ให้เป็น 0 ?')">เคลียร์ยอด</button>
          {% if a.enabled %}<button name="op" value="disable" class="btn btn-outline-secondary btn-sm">ปิดเครดิต</button>
          {% else %}<button name="op" value="enable" class="btn btn-outline-primary btn-sm">เปิดเครดิต</button>{% endif %}
        </form></td>
      {% else %}<td>
        <form method="POST" action="{{ action }}" class="d-flex flex-wrap gap-1 justify-content-center">
          {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
          <input type="hidden" name="target" value="{{ a.kind }}:{{ a.id }}">
          <input type="number" name="amount" step="0.01" min="0.01" class="form-control form-control-sm" placeholder="จำนวนเงิน" style="width:110px" required>
          <input type="text" name="note" class="form-control form-control-sm" placeholder="หมายเหตุ" style="width:110px" maxlength="200">
          <button name="op" value="transfer" class="btn btn-success btn-sm">➡️ โอนให้</button>
          <button name="op" value="reclaim" class="btn btn-outline-warning btn-sm" onclick="return confirm('ดึงเครดิตคืนจาก {{ a.name }} ?')">⬅️ ดึงคืน</button>
        </form></td>{% endif %}</tr>
    {% else %}<tr><td colspan="6" class="text-muted py-3">{{ 'ไม่มีบัญชี' if is_admin else 'ยังไม่มีผู้ใช้/ลูกค้าใต้สายงานของคุณ' }}</td></tr>{% endfor %}
    </tbody>
  </table></div>
  <h6 class="fw-bold mt-3">🧾 รายการล่าสุด</h6>
  <div class="table-responsive" style="max-height:320px"><table class="table table-sm table-striped table-bordered text-center" style="font-size:.8rem">
    <thead class="table-light"><tr><th>เวลา</th><th>บัญชี</th><th>ประเภท</th><th>จำนวน</th><th>บิล</th><th>หมายเหตุ</th><th>โดย</th></tr></thead><tbody>
    {% for l in ledger %}<tr><td>{{ l[0] }}</td><td>{{ l[1] }}</td><td>{{ l[2] }}</td><td class="{{ 'text-success' if l[3] > 0 else 'text-danger' }}">{{ "{:+,.2f}".format(l[3]) }}</td><td>{{ l[4] or '' }}</td><td>{{ l[5] or '' }}</td><td>{{ l[6] }}</td></tr>
    {% else %}<tr><td colspan="7" class="text-muted">ยังไม่มีรายการ</td></tr>{% endfor %}</tbody></table></div>
</div>
<script>document.getElementById('cr-q').oninput=function(){var q=this.value.toLowerCase();document.querySelectorAll('#cr-t tbody tr').forEach(function(r){r.style.display=r.textContent.toLowerCase().indexOf(q)<0?'none':'';});};</script>
"""

_KIND_TH = {"transfer_out": "โอนออก", "transfer_in": "รับโอน", "reclaim_out": "ถูกดึงคืน", "reclaim_in": "ดึงคืนเข้า", "allocate": "จัดสรร", "adjust": "หัก/ปรับ", "settle": "เคลียร์ยอด", "purchase": "ซื้อโพย", "refund": "คืนเครดิต", "payment": "รับชำระ"}


def render_credits(c, me, action, hidden):
    is_admin = me["role"] == "Admin"
    if is_admin:
        c.execute("SELECT 'User', id, username, COALESCE(credit_enabled,FALSE) FROM Users ORDER BY username LIMIT 1000")
        accts = c.fetchall()
        c.execute("SELECT 'Customer', id, name, COALESCE(credit_enabled,FALSE) FROM Customers ORDER BY name LIMIT 2000")
        accts += c.fetchall()
    else:
        subs = get_subtree(c, me["username"])
        low = [n.lower() for n in subs]
        c.execute("SELECT 'User', id, username, COALESCE(credit_enabled,FALSE) FROM Users WHERE LOWER(username) = ANY(%s) AND id<>%s ORDER BY username LIMIT 1000", (low, me["id"]))
        accts = c.fetchall()
        c.execute("SELECT 'Customer', id, name, COALESCE(credit_enabled,FALSE) FROM Customers WHERE LOWER(owner_username) = ANY(%s) ORDER BY name LIMIT 2000", (low,))
        accts += c.fetchall()
    c.execute("SELECT target_type, target_id, COALESCE(SUM(delta),0), COALESCE(SUM(CASE WHEN kind IN ('purchase') THEN -delta END),0) "
              "FROM CreditLedger GROUP BY target_type, target_id")
    bal = {(r[0], r[1]): (float(r[2]), float(r[3])) for r in c.fetchall()}
    rows = [{"kind": k, "id": i, "name": n, "enabled": e, "balance": bal.get((k, i), (0, 0))[0], "used": bal.get((k, i), (0, 0))[1]}
            for k, i, n, e in accts]
    rows.sort(key=lambda r: (not r["enabled"], r["name"].lower()))
    names = {(r["kind"], r["id"]): r["name"] for r in rows}
    my_balance = 0.0
    if not is_admin:
        my_balance = credit_balance(c, "User", me["id"])
        names[("User", me["id"])] = me["username"] + " (คุณ)"
    if is_admin:
        c.execute("SELECT created_at, target_type, target_id, kind, delta, bill_no, note, by_user FROM CreditLedger ORDER BY id DESC LIMIT 60")
    else:
        keys = list(names)
        c.execute("SELECT created_at, target_type, target_id, kind, delta, bill_no, note, by_user FROM CreditLedger ORDER BY id DESC LIMIT 1500")
    ledger = []
    for r in c.fetchall():
        nm = names.get((r[1], r[2]))
        if nm is None and not is_admin:
            continue
        ledger.append((r[0], nm or f"{r[1]}#{r[2]}", _KIND_TH.get(r[3], r[3]), float(r[4]), r[5], r[6], r[7]))
    return _Jinja(_CREDIT_HTML, autoescape=True).render(accts=rows, ledger=ledger[:60], action=action, hidden=hidden, is_admin=is_admin,
                                                    my_balance=my_balance, me_name=me["username"])


# ============================================================ เชื่อมต่อ LINE / Facebook Messenger

CHANNELS = {
    "line": {"title": "LINE Official Account", "fields": [
        ("access_token", "Channel access token (long-lived)", True),
        ("channel_secret", "Channel secret", True)]},
    "messenger": {"title": "Facebook Messenger (Page)", "fields": [
        ("access_token", "Page access token", True),
        ("app_secret", "App secret", True),
        ("verify_token", "Verify token (ตั้งเองอะไรก็ได้ แล้วใช้ค่าเดียวกันในหน้า Webhook ของ Meta)", False)]},
    "telegram": {"title": "Telegram Bot", "fields": [
        ("bot_token", "Bot token (ได้จาก @BotFather เช่น 123456:ABC...)", True)]},
}


def chan_get(c, owner, channel):
    c.execute("SELECT webhook_key, config, COALESCE(enabled, TRUE) FROM ChannelSettings WHERE owner_username=%s AND channel=%s", (owner, channel))
    r = c.fetchone()
    if not r:
        return None
    try:
        cfg = json.loads(r[1] or "{}")
    except ValueError:
        cfg = {}
    return {"key": r[0], "cfg": cfg, "enabled": bool(r[2])}


def chan_by_key(c, channel, key):
    c.execute("SELECT owner_username, config, COALESCE(enabled, TRUE) FROM ChannelSettings WHERE channel=%s AND webhook_key=%s", (channel, key))
    r = c.fetchone()
    if not r or not r[2]:
        return None
    try:
        return {"owner": r[0], "cfg": json.loads(r[1] or "{}")}
    except ValueError:
        return None


def chan_save(c, owner, channel, new_cfg, enabled=True):
    """บันทึกค่า: ช่องที่เว้นว่างจะคงค่าเดิมไว้ (ไม่แสดงรหัสลับกลับมาในหน้าเว็บ)"""
    if channel not in CHANNELS:
        return False
    cur = chan_get(c, owner, channel)
    cfg = dict(cur["cfg"]) if cur else {}
    for k, _label, _secret in CHANNELS[channel]["fields"]:
        v = (new_cfg.get(k) or "").strip()
        if v:
            cfg[k] = v
    now = get_thai_time().strftime("%Y-%m-%d %H:%M:%S")
    if cur:
        c.execute("UPDATE ChannelSettings SET config=%s, enabled=%s, updated_at=%s WHERE owner_username=%s AND channel=%s",
                  (json.dumps(cfg, ensure_ascii=False), enabled, now, owner, channel))
    else:
        c.execute("INSERT INTO ChannelSettings (owner_username, channel, webhook_key, config, enabled, updated_at) VALUES (%s,%s,%s,%s,%s,%s)",
                  (owner, channel, secrets.token_urlsafe(18), json.dumps(cfg, ensure_ascii=False), enabled, now))
    return True


def verify_line_signature(secret, body: bytes, signature: str):
    mac = base64.b64encode(hmac.new(secret.encode(), body, hashlib.sha256).digest()).decode()
    return hmac.compare_digest(mac, signature or "")


def verify_fb_signature(secret, body: bytes, header: str):
    mac = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(mac, header or "")


def _post_json(url, payload, headers):
    req = urllib.request.Request(url, data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                                 headers={"Content-Type": "application/json", **headers}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            return r.status, r.read().decode("utf-8", "ignore")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "ignore")[:300]
    except Exception as e:     # เครือข่าย/หมดเวลา
        return 0, str(e)[:200]


def line_send(cfg, to=None, messages=None, reply_token=None):
    tok = cfg.get("access_token")
    if not tok:
        return False, "ยังไม่ได้ตั้งค่า LINE access token"
    hdr = {"Authorization": f"Bearer {tok}"}
    if reply_token:
        st, body = _post_json("https://api.line.me/v2/bot/message/reply", {"replyToken": reply_token, "messages": messages}, hdr)
    else:
        st, body = _post_json("https://api.line.me/v2/bot/message/push", {"to": to, "messages": messages}, hdr)
    return (st == 200), ("" if st == 200 else f"LINE {st}: {body[:120]}")


def messenger_send(cfg, psid, text):
    tok = cfg.get("access_token")
    if not tok:
        return False, "ยังไม่ได้ตั้งค่า Page access token"
    st, body = _post_json("https://graph.facebook.com/v19.0/me/messages?access_token=" + quote(tok),
                          {"recipient": {"id": psid}, "messaging_type": "RESPONSE", "message": {"text": text[:1900]}}, {})
    return (st == 200), ("" if st == 200 else f"Messenger {st}: {body[:120]}")


def _multipart(fields, files):
    """สร้างข้อมูล multipart/form-data (ไม่พึ่งไลบรารีเพิ่ม)  files = {ชื่อฟิลด์: (ชื่อไฟล์, bytes, mime)}"""
    bd = "----lotto" + secrets.token_hex(12)
    out = []
    for k, v in fields.items():
        out.append(f'--{bd}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode("utf-8"))
    for k, (fn, data, mime) in files.items():
        out.append(f'--{bd}\r\nContent-Disposition: form-data; name="{k}"; filename="{fn}"\r\nContent-Type: {mime}\r\n\r\n'.encode("utf-8"))
        out.append(data)
        out.append(b"\r\n")
    out.append(f"--{bd}--\r\n".encode())
    return b"".join(out), f"multipart/form-data; boundary={bd}"


def _post_multipart(url, fields, files):
    body, ctype = _multipart(fields, files)
    req = urllib.request.Request(url, data=body, headers={"Content-Type": ctype}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read().decode("utf-8", "ignore")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "ignore")[:300]
    except Exception as e:
        return 0, str(e)[:200]


def telegram_api(cfg, method, payload=None, files=None, fields=None):
    tok = cfg.get("bot_token")
    if not tok:
        return False, "ยังไม่ได้ตั้งค่า Bot token"
    url = f"https://api.telegram.org/bot{tok}/{method}"
    if files:
        st, body = _post_multipart(url, fields or {}, files)
    else:
        st, body = _post_json(url, payload or {}, {})
    return (st == 200), ("" if st == 200 else f"Telegram {st}: {body[:120]}")


def telegram_send(cfg, chat_id, text):
    return telegram_api(cfg, "sendMessage", {"chat_id": chat_id, "text": text[:4000]})


def telegram_set_webhook(cfg, url, secret):
    return telegram_api(cfg, "setWebhook", {"url": url, "secret_token": secret, "allowed_updates": ["message"]})


def send_text(channel, cfg, ext_id, text, reply_token=None):
    if channel == "line":
        return line_send(cfg, to=ext_id, messages=[{"type": "text", "text": text[:4900]}], reply_token=reply_token)
    if channel == "telegram":
        return telegram_send(cfg, ext_id, text)
    return messenger_send(cfg, ext_id, text)


def messenger_send_image(cfg, psid, png, name="bill.png"):
    tok = cfg.get("access_token")
    if not tok:
        return False, "ยังไม่ได้ตั้งค่า Page access token"
    st, body = _post_multipart("https://graph.facebook.com/v19.0/me/messages?access_token=" + quote(tok),
                               {"recipient": json.dumps({"id": psid}), "messaging_type": "RESPONSE",
                                "message": json.dumps({"attachment": {"type": "image", "payload": {"is_reusable": False}}})},
                               {"filedata": (name, png, "image/png")})
    return (st == 200), ("" if st == 200 else f"Messenger {st}: {body[:120]}")


def telegram_send_image(cfg, chat_id, png, caption="", name="bill.png"):
    return telegram_api(cfg, "sendPhoto", files={"photo": (name, png, "image/png")},
                        fields={"chat_id": str(chat_id), "caption": caption[:1000]})


# ------------------------------------------------------------ บิลเป็นรูปภาพ (PNG)

_FONT_DIRS = [os.environ.get("BILL_FONT_DIR", ""), os.path.join(os.path.dirname(os.path.abspath(__file__)), "fonts"),
              "/usr/share/fonts/opentype/tlwg", "/usr/share/fonts/truetype/tlwg"]


def _find_font(bold):
    for d in _FONT_DIRS:
        for nm in (("Loma-Bold.otf", "Garuda-Bold.ttf", "THSarabunNew Bold.ttf") if bold else ("Loma.otf", "Garuda.ttf", "THSarabunNew.ttf")):
            if d and os.path.exists(os.path.join(d, nm)):
                return os.path.join(d, nm)
    return None


def bill_image_png(b, with_disc=False):
    """วาดบิลเป็นไฟล์ PNG (ภาษาไทย)  with_disc=True คือบิลใบที่ 2 (มีส่วนลดและยอดสุทธิ)  ต้องมี Pillow + ฟอนต์ใน ./fonts"""
    from PIL import Image, ImageDraw, ImageFont
    import io
    fr, fb = _find_font(False), _find_font(True)
    if not fr:
        raise RuntimeError("ไม่พบฟอนต์ไทยสำหรับวาดบิล (วางไฟล์ Loma.otf / Loma-Bold.otf ในโฟลเดอร์ fonts)")

    def F(sz, bold=False):
        return ImageFont.truetype((fb if bold and fb else fr), sz)

    W, M = 760, 28
    rows = b["rows"]
    LIM = 150
    shown = rows[:LIM]
    RH, HEAD = 36, 196
    H = HEAD + 44 + RH * len(shown) + (30 if len(rows) > LIM else 0) + (110 if with_disc else 70) + 40
    im = Image.new("RGB", (W, H), "#ffffff")
    d = ImageDraw.Draw(im)
    d.rectangle([0, 0, W, 96], fill="#111111")
    d.text((W // 2, 34), str(b["lotto"]), font=F(34, True), fill="#f3e5ab", anchor="mm")
    d.text((W // 2, 72), f"งวดวันที่ {b['draw']}" + ("   (ใบที่ 2 – มีส่วนลด)" if with_disc else ""), font=F(22), fill="#ffffff", anchor="mm")
    y = 112
    d.text((M, y), f"เลขที่บิล {b['bill_no']}", font=F(22, True), fill="#111111")
    d.text((W - M, y), str(b["ts"]), font=F(20), fill="#555555", anchor="ra")
    y += 30
    d.text((M, y), f"ลูกค้า: {b['customer']}", font=F(22), fill="#111111")
    d.text((W - M, y), f"ผู้ขาย: {b['seller']}", font=F(22), fill="#111111", anchor="ra")
    y = HEAD
    if with_disc:
        cols = [("เลข", 0.07, "l"), ("บน/3ตรง", 0.22, "r"), ("ล่าง/โต๊ด", 0.22, "r"), ("รวม", 0.17, "r"), ("ส่วนลด", 0.16, "r"), ("สุทธิ", 0.16, "r")]
    else:
        cols = [("เลข", 0.10, "l"), ("บน/3ตรง", 0.30, "r"), ("ล่าง/โต๊ด", 0.30, "r"), ("รวม", 0.30, "r")]
    inner = W - 2 * M
    xs, x = [], M
    for _n_, wf, al in cols:
        xs.append((x, x + int(inner * wf), al))
        x += int(inner * wf)
    d.rectangle([M, y - 4, W - M, y + 36], fill="#222222")
    for (x0, x1, al), (nm, _w, _a) in zip(xs, cols):
        d.text((x0 + 8 if al == "l" else x1 - 8, y + 16), nm, font=F(20, True), fill="#ffffff", anchor="lm" if al == "l" else "rm")
    y += 40

    def cell(v, rate):
        t = _n(v)
        return t + (f" ({rate:g})" if v and rate else "")
    for i, r in enumerate(shown):
        if i % 2:
            d.rectangle([M, y, W - M, y + RH], fill="#f4f4f4")
        vals = [str(r["num"]), cell(r["top"], r["top_rate"]), cell(r["bot"], r["bot_rate"]), _n(r["total"])]
        if with_disc:
            vals += [_n(r["disc"]), _n(r["net"])]
        for (x0, x1, al), v in zip(xs, vals):
            d.text((x0 + 8 if al == "l" else x1 - 8, y + RH // 2), v, font=F(20, al == "l"), fill="#111111", anchor="lm" if al == "l" else "rm")
        y += RH
    if len(rows) > LIM:
        d.text((M, y + 4), f"... และอีก {len(rows) - LIM} รายการ", font=F(20), fill="#888888")
        y += 30
    d.line([M, y + 6, W - M, y + 6], fill="#111111", width=2)
    y += 20
    d.text((M, y), "ยอดรวม", font=F(26, True), fill="#198754")
    d.text((W - M, y), f"{b['total']:,.2f} บาท", font=F(26, True), fill="#198754", anchor="ra")
    if with_disc:
        y += 38
        d.text((M, y), f"ส่วนลด {b['disc']:,.2f}", font=F(22), fill="#c0392b")
        d.text((W - M, y), f"สุทธิ {b['net']:,.2f} บาท", font=F(26, True), fill="#111111", anchor="ra")
    buf = io.BytesIO()
    im.save(buf, "PNG", optimize=True)
    return buf.getvalue()


def bill_image_token(bill_no, with_disc=False):
    return _sign(f"billimg|{bill_no}|{1 if with_disc else 0}")[:32]


def bill_image_url(base, bill_no, with_disc=False):
    """URL สาธารณะของรูปบิล (เซ็นด้วย SECRET_KEY ใช้ให้ LINE ดึงรูป)"""
    return f"{base.rstrip('/')}/bill-img/{quote(bill_no, safe='')}/{bill_image_token(bill_no, with_disc)}.png" + ("?d=1" if with_disc else "")


def bill_image_response_data(bill_no, token, with_disc):
    """ตรวจโทเค็นแล้วคืน bytes ของ PNG (หรือ None)"""
    if not hmac.compare_digest(token or "", bill_image_token(bill_no, with_disc)):
        return None
    with db() as conn:
        b = bill_dict(conn.cursor(), bill_no)
    return bill_image_png(b, with_disc) if b else None


def _n(v):
    return f"{v:,.2f}".rstrip("0").rstrip(".") if v else "-"


def bill_text(b):
    """ข้อความบิล (ใช้ส่งทาง Messenger / สำรองของ LINE)  b = dict จาก bill_dict"""
    lines = [f"🎟️ {b['lotto']} งวด {b['draw']}", f"เลขที่บิล {b['bill_no']}", f"วันที่ {b['ts']}",
             f"ลูกค้า: {b['customer']}   ผู้ขาย: {b['seller']}", "─" * 18, "เลข | บน/3ตรง | ล่าง/โต๊ด | รวม"]
    for r in b["rows"][:120]:
        lines.append(f"{r['num']} | {_n(r['top'])}{'('+format(r['top_rate'],'g')+')' if r['top_rate'] else ''} | "
                     f"{_n(r['bot'])}{'('+format(r['bot_rate'],'g')+')' if r['bot_rate'] else ''} | {_n(r['total'])}")
    if len(b["rows"]) > 120:
        lines.append(f"... และอีก {len(b['rows']) - 120} รายการ")
    lines += ["─" * 18, f"ยอดรวม {b['total']:,.2f} บาท"]
    return "\n".join(lines)


def bill_flex(b):
    """LINE Flex Message หน้าตาเป็นบิล (ไม่ต้องใช้ไฟล์รูป/ฟอนต์บนเซิร์ฟเวอร์)"""
    def t(text, **kw):
        return {"type": "text", "text": str(text), "size": kw.pop("size", "sm"), **kw}

    def row(cells, bold=False, color=None):
        out = []
        for i, (txt, flex, align) in enumerate(cells):
            kw = {"flex": flex, "align": align, "wrap": True}
            if bold:
                kw["weight"] = "bold"
            if color:
                kw["color"] = color
            out.append(t(txt, **kw))
        return {"type": "box", "layout": "horizontal", "contents": out, "margin": "xs"}

    body = [
        row([(b["ts"], 1, "start"), (b["bill_no"], 1, "end")]),
        row([("ลูกค้า: " + b["customer"], 1, "start"), ("ผู้ขาย: " + b["seller"], 1, "end")]),
        {"type": "separator", "margin": "md"},
        row([("เลข", 2, "start"), ("บน/3ตรง", 3, "end"), ("ล่าง/โต๊ด", 3, "end"), ("รวม", 2, "end")], bold=True),
    ]
    for r in b["rows"][:60]:
        body.append(row([(r["num"], 2, "start"),
                         (_n(r["top"]) + (f" ({r['top_rate']:g})" if r["top_rate"] and r["top"] else ""), 3, "end"),
                         (_n(r["bot"]) + (f" ({r['bot_rate']:g})" if r["bot_rate"] and r["bot"] else ""), 3, "end"),
                         (_n(r["total"]), 2, "end")]))
    if len(b["rows"]) > 60:
        body.append(t(f"... และอีก {len(b['rows']) - 60} รายการ", color="#888888"))
    body += [{"type": "separator", "margin": "md"},
             row([("ยอดรวม", 1, "start"), (f"{b['total']:,.2f} บาท", 1, "end")], bold=True, color="#198754")]
    return {"type": "flex", "altText": f"บิล {b['bill_no']} ยอด {b['total']:,.2f}",
            "contents": {"type": "bubble", "size": "mega",
                         "header": {"type": "box", "layout": "vertical", "backgroundColor": "#111111", "contents": [
                             t(b["lotto"], color="#f3e5ab", weight="bold", size="lg", align="center"),
                             t("งวด " + str(b["draw"]), color="#ffffff", align="center")]},
                         "body": {"type": "box", "layout": "vertical", "contents": body}}}


def bill_dict(c, bill_no):
    """โหลดบิลที่บันทึกแล้วจาก Transactions เป็น dict (สำหรับส่งให้ลูกค้า)"""
    c.execute("SELECT id, num, type, amount, status, payout_rate, username, timestamp, customer_name, lotto_name, draw_date, "
              "discount, net, customer_id, customer_type FROM Transactions WHERE bill_no=%s ORDER BY id", (bill_no,))
    rs = c.fetchall()
    if not rs:
        return None
    drafts = [(r[0], r[1], r[3], r[4], r[2], r[5], r[11], r[12]) for r in rs]
    rows, tot = group_draft(drafts)
    return {"bill_no": bill_no, "lotto": rs[0][9], "draw": rs[0][10], "ts": rs[0][7], "customer": rs[0][8], "seller": rs[0][6],
            "rows": rows, "total": tot["amt"], "disc": tot["disc"], "net": tot["net"],
            "customer_id": rs[0][13], "customer_type": rs[0][14]}


def send_bill_to_customer(c, owner, bill, base_url=""):
    """ส่งบิลใบแรก (ไม่มีส่วนลด) เป็น "รูปภาพ" ให้ลูกค้าทุกช่องทางที่ผูกไว้ ถ้าวาดรูป/ส่งรูปไม่ได้จะสำรองเป็นข้อความ
    คืน (จำนวนที่ส่งสำเร็จ, [ข้อผิดพลาด])"""
    if not bill or bill.get("customer_type") != "Customer":
        return 0, []
    c.execute("SELECT channel, external_id FROM ChannelLinks WHERE owner_username=%s AND customer_id=%s", (owner, bill["customer_id"]))
    links = c.fetchall()
    sent, errs = 0, []
    png = None
    if links:
        try:
            png = bill_image_png(bill)
        except Exception as e:
            errs.append("วาดรูปบิลไม่สำเร็จ ส่งเป็นข้อความแทน: " + str(e)[:80])
    cap = f"บิล {bill['bill_no']} ยอด {bill['total']:,.2f} บาท"
    for channel, ext in links:
        ch = chan_get(c, owner, channel)
        if not ch or not ch["enabled"]:
            continue
        ok, err = False, ""
        if channel == "line":
            if png and base_url.startswith("https://"):
                u = bill_image_url(base_url, bill["bill_no"])
                ok, err = line_send(ch["cfg"], to=ext, messages=[{"type": "image", "originalContentUrl": u, "previewImageUrl": u}])
            if not ok:
                ok, err = line_send(ch["cfg"], to=ext, messages=[bill_flex(bill)])
        elif channel == "telegram":
            if png:
                ok, err = telegram_send_image(ch["cfg"], ext, png, cap)
            if not ok:
                ok, err = telegram_send(ch["cfg"], ext, bill_text(bill))
        else:
            if png:
                ok, err = messenger_send_image(ch["cfg"], ext, png)
            if not ok:
                ok, err = messenger_send(ch["cfg"], ext, bill_text(bill))
        sent += 1 if ok else 0
        if not ok:
            errs.append(err)
    return sent, errs


HELP_TEXT = ("วิธีส่งโพย:\n14=10*10,41=10*10\n123=100*50\n(เลข=ยอดบน*ยอดล่าง คั่นด้วยคอมมาหรือขึ้นบรรทัดใหม่)\n"
             "เลขยอดเท่ากัน: 14,41=10*10  ไม่ซื้อฝั่งใดใส่ 0 เช่น 456=0*50\n"
             "เลือกหวย: พิมพ์ \"หวย ชื่อหวย\"   ดูเครดิต: พิมพ์ \"เครดิต\"")


def handle_chat_message(c, owner, channel, ext_id, text):
    """ประมวลผลข้อความจากลูกค้าในแชท  คืนข้อความตอบกลับ"""
    text = (text or "").strip()
    if not text:
        return None
    c.execute("SELECT id, customer_id, campaign_id FROM ChannelLinks WHERE channel=%s AND external_id=%s AND owner_username=%s",
              (channel, ext_id, owner))
    link = c.fetchone()
    m = re.fullmatch(r"(?:ผูก|link|bind)\s+([A-Za-z0-9]{4,10})", text, re.I)
    if m:
        c.execute("SELECT id, name FROM Customers WHERE LOWER(owner_username)=LOWER(%s) AND UPPER(link_code)=UPPER(%s)", (owner, m.group(1)))
        cu = c.fetchone()
        if not cu:
            return "ไม่พบรหัสนี้ กรุณาตรวจสอบรหัสผูกบัญชีกับผู้ขายอีกครั้ง"
        now = get_thai_time().strftime("%Y-%m-%d %H:%M:%S")
        if link:
            c.execute("UPDATE ChannelLinks SET customer_id=%s, campaign_id=NULL WHERE id=%s", (cu[0], link[0]))
        else:
            c.execute("INSERT INTO ChannelLinks (channel, external_id, owner_username, customer_id, created_at) VALUES (%s,%s,%s,%s,%s)",
                      (channel, ext_id, owner, cu[0], now))
        return f"ผูกบัญชีกับ \"{cu[1]}\" สำเร็จ ✅\n\n" + HELP_TEXT
    if not link:
        return "ยังไม่ได้ผูกบัญชี กรุณาพิมพ์: ผูก <รหัสลูกค้า> (ขอรหัสจากผู้ขาย)"
    link_id, cust_id, camp_id = link
    if re.fullmatch(r"(เครดิต|credit)", text, re.I):
        if not credit_enabled(c, "Customer", cust_id):
            return "บัญชีของคุณไม่ได้ใช้ระบบเครดิต"
        return f"เครดิตคงเหลือ {credit_balance(c, 'Customer', cust_id):,.2f} บาท"

    c.execute("SELECT id FROM LotteryCampaigns WHERE status='Active' ORDER BY id DESC")
    open_camps = []
    for (cid,) in c.fetchall():
        camp = get_campaign(c, cid)
        if camp and campaign_open(camp)[0]:
            open_camps.append(camp)
    m = re.match(r"(?:หวย|lotto)\s+(.+)", text, re.I)
    if m:
        kw = m.group(1).strip().lower()
        hit = [k for k in open_camps if kw in (k["lotto_name"] or "").lower()]
        if len(hit) == 1:
            c.execute("UPDATE ChannelLinks SET campaign_id=%s WHERE id=%s", (hit[0]["id"], link_id))
            return f"เลือกหวย: {hit[0]['lotto_name']} งวด {hit[0]['draw_date']} ✅ ส่งโพยได้เลย"
        if not hit:
            return "ไม่พบหวยที่เปิดรับตามชื่อนี้\nหวยที่เปิดรับ:\n" + "\n".join("• " + k["lotto_name"] for k in open_camps[:15])
        return "พบหลายหวย กรุณาระบุให้ชัดขึ้น:\n" + "\n".join("• " + k["lotto_name"] for k in hit[:15])

    entries, errors = parse_quick(text)
    if not entries:
        return ("อ่านโพยไม่ได้\n" + "\n".join(errors[:5]) + "\n\n" if errors else "") + HELP_TEXT
    camp = next((k for k in open_camps if k["id"] == camp_id), None)
    if not camp:
        if len(open_camps) == 1:
            camp = open_camps[0]
        elif not open_camps:
            return "ขณะนี้ไม่มีหวยที่เปิดรับ"
        else:
            return "มีหวยเปิดรับหลายรายการ กรุณาเลือกก่อน พิมพ์: หวย <ชื่อหวย>\n" + "\n".join("• " + k["lotto_name"] for k in open_camps[:15])
    rates, _ = get_rates(c, str(cust_id), camp["lotto_name"])
    if not rates:
        return "ยังไม่ได้ตั้งเรตของคุณสำหรับหวยนี้ กรุณาติดต่อผู้ขาย"
    blocked = get_blocked_map_for(c, owner, camp["lotto_name"], camp["draw_date"])
    rows, rejected, invalid = make_draft_rows(rates, blocked, entries, owner, "Customer", cust_id, camp)
    if rows:
        c.executemany("INSERT INTO TempDraft (username, customer_id, customer_type, num, amt_teng, type, payout_rate, discount, net, "
                      "status, lotto_name, draw_date) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)", rows)
    total = sum(r[4] for r in rows)
    msg = [f"รับโพยแล้ว {len(rows)} รายการ ยอด {total:,.2f} บาท\n{camp['lotto_name']} งวด {camp['draw_date']}\nรอผู้ขายตรวจและออกบิลให้ค่ะ"] if rows else ["ไม่มีรายการที่บันทึกได้"]
    if rejected:
        msg.append("เลขปิดรับ: " + ", ".join(rejected[:30]))
    if errors:
        msg.append("อ่านไม่ได้: " + "; ".join(errors[:3]))
    return "\n".join(msg)


# ------------------------------------------------------------ ประมวลผล webhook (ใช้ร่วมกันทั้งสองระบบ)

def process_webhook(channel, key, body: bytes, headers):
    """คืนรหัสสถานะ HTTP  headers = dict ที่คีย์เป็นตัวพิมพ์เล็ก"""
    replies, cfg = [], None
    try:
        data = json.loads(body.decode("utf-8") or "{}")
    except ValueError:
        return 400
    with db() as conn:
        c = conn.cursor()
        ch = chan_by_key(c, channel, key)
        if not ch:
            return 404
        owner, cfg = ch["owner"], ch["cfg"]
        if channel == "line":
            if not cfg.get("channel_secret") or not verify_line_signature(cfg["channel_secret"], body, headers.get("x-line-signature", "")):
                return 403
            for ev in data.get("events") or []:
                msg = ev.get("message") or {}
                uid = (ev.get("source") or {}).get("userId")
                if ev.get("type") == "message" and msg.get("type") == "text" and uid:
                    t = handle_chat_message(c, owner, "line", uid, msg.get("text", ""))
                    if t:
                        replies.append((uid, t, ev.get("replyToken")))
        elif channel == "messenger":
            if not cfg.get("app_secret") or not verify_fb_signature(cfg["app_secret"], body, headers.get("x-hub-signature-256", "")):
                return 403
            for entry in data.get("entry") or []:
                for m in entry.get("messaging") or []:
                    psid, text = (m.get("sender") or {}).get("id"), (m.get("message") or {}).get("text")
                    if psid and text and not (m.get("message") or {}).get("is_echo"):
                        t = handle_chat_message(c, owner, "messenger", psid, text)
                        if t:
                            replies.append((psid, t, None))
        elif channel == "telegram":
            # Telegram ส่งรหัสลับที่เราตั้งตอน setWebhook มาใน header (ใช้ webhook_key เป็นรหัส)
            if not hmac.compare_digest(headers.get("x-telegram-bot-api-secret-token", ""), key):
                return 403
            msg = data.get("message") or {}
            chat_id = (msg.get("chat") or {}).get("id")
            text = msg.get("text")
            if chat_id and text and not (msg.get("from") or {}).get("is_bot"):
                text = re.sub(r"^/(start|help)(@\w+)?\s*", "", text).strip() or "help"
                if text.lower() == "help":
                    replies.append((str(chat_id), "ยินดีต้อนรับ \U0001F44B ผูกบัญชีก่อนโดยพิมพ์: ผูก <รหัสลูกค้า>\n\n" + HELP_TEXT, None))
                else:
                    t = handle_chat_message(c, owner, "telegram", str(chat_id), text)
                    if t:
                        replies.append((str(chat_id), t, None))
        else:
            return 404
    for ext, text, token in replies:
        ok, err = send_text(channel, cfg, ext, text, reply_token=token)
        if not ok:
            print(channel, "reply failed:", err)
    return 200


# ------------------------------------------------------------ หน้าตั้งค่าเชื่อมต่อแชท (ใช้ร่วมกันทั้งสองระบบ)

_INTEG_HTML = """
<div class="container my-3" style="max-width:900px">
  <h3 class="fw-bold text-primary mb-1">🔗 เชื่อมต่อแชท (LINE / Messenger / Telegram)</h3>
  <p class="text-muted small">ตั้งค่าบัญชีของคุณเองเพื่อ ① รับโพยจากลูกค้าทางแชทเข้าโพยร่าง ② ส่งบิลเป็นรูปภาพให้ลูกค้าเมื่อกด "บันทึกบิล/ส่งบิล" ลูกค้าผูกบัญชีโดยพิมพ์ <code>ผูก รหัส</code> ในแชท (รหัสดูได้ที่หน้า "จัดการลูกค้า")</p>
  {% for ch in channels %}
  <div class="card shadow-sm p-3 mb-3">
    <h5 class="fw-bold">{{ ch.title }} {% if ch.saved %}<span class="badge {{ 'bg-success' if ch.enabled else 'bg-secondary' }}">{{ 'เปิดใช้งาน' if ch.enabled else 'ปิดอยู่' }}</span>{% else %}<span class="badge bg-light text-dark border">ยังไม่ตั้งค่า</span>{% endif %}</h5>
    {% if ch.key %}
    <div class="mb-2"><label class="form-label small fw-bold mb-0">Webhook URL (นำไปวางในหน้าตั้งค่าของ {{ {'line':'LINE Developers','messenger':'Meta for Developers','telegram':'Telegram (ระบบตั้งให้อัตโนมัติเมื่อกดบันทึก)'}[ch.id] }})</label>
      <input class="form-control form-control-sm" readonly value="{{ ch.url }}" onclick="this.select()"></div>
    {% else %}<div class="alert alert-light border py-1 small">บันทึกค่าด้านล่างก่อน ระบบจะสร้าง Webhook URL ให้</div>{% endif %}
    <form method="POST" action="{{ action }}">
      {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
      <input type="hidden" name="channel" value="{{ ch.id }}">
      {% for f in ch.fields %}
      <div class="mb-2"><label class="form-label small fw-bold mb-0">{{ f.label }}</label>
        <input type="{{ 'password' if f.secret else 'text' }}" name="{{ f.key }}" class="form-control form-control-sm" autocomplete="off"
          placeholder="{{ 'ตั้งค่าแล้ว — เว้นว่างเพื่อคงค่าเดิม' if f.has else '' }}" value="{{ '' if f.secret else f.value }}"></div>
      {% endfor %}
      <div class="form-check mb-2"><input class="form-check-input" type="checkbox" name="enabled" value="1" id="en_{{ ch.id }}" {{ 'checked' if ch.enabled or not ch.saved }}><label class="form-check-label small" for="en_{{ ch.id }}">เปิดใช้งาน</label></div>
      <button class="btn btn-primary btn-sm fw-bold px-4">💾 บันทึก</button>
    </form>
    <details class="mt-2 small"><summary class="fw-bold">วิธีตั้งค่า</summary>
      {% if ch.id == 'line' %}
      <ol class="mb-0"><li>สร้าง Messaging API channel ที่ LINE Developers Console</li><li>คัดลอก Channel secret และออก Channel access token (long-lived) มาใส่ด้านบน</li><li>วาง Webhook URL ในแท็บ Messaging API → เปิด "Use webhook"</li><li>ลูกค้าเพิ่มเพื่อน OA แล้วพิมพ์ <code>ผูก รหัสลูกค้า</code></li></ol>
      {% elif ch.id == 'telegram' %}
      <ol class="mb-0"><li>เปิดแชท @BotFather ใน Telegram พิมพ์ <code>/newbot</code> ตั้งชื่อบอท แล้วคัดลอก Bot token มาใส่ด้านบน</li><li>กด "บันทึก" — ระบบจะตั้ง Webhook ให้อัตโนมัติ</li><li>ลูกค้าเปิดบอทของคุณ กด Start แล้วพิมพ์ <code>ผูก รหัสลูกค้า</code></li></ol>
      {% else %}
      <ol class="mb-0"><li>สร้างแอปที่ Meta for Developers เพิ่มผลิตภัณฑ์ Messenger และเชื่อมกับ Facebook Page</li><li>คัดลอก Page access token และ App secret มาใส่ด้านบน ตั้ง Verify token เอง</li><li>ที่หน้า Webhooks ใส่ Callback URL (ด้านบน) และ Verify token เดียวกัน แล้ว subscribe เหตุการณ์ <code>messages</code></li><li>ลูกค้าส่งข้อความหาเพจแล้วพิมพ์ <code>ผูก รหัสลูกค้า</code></li></ol>
      {% endif %}
    </details>
  </div>
  {% endfor %}
</div>
"""


def render_integrations(c, me, base, action, hidden):
    channels = []
    for cid, meta in CHANNELS.items():
        cur = chan_get(c, me["username"], cid)
        cfg = cur["cfg"] if cur else {}
        channels.append({"id": cid, "title": meta["title"], "saved": bool(cur), "enabled": bool(cur and cur["enabled"]),
                         "key": cur["key"] if cur else "", "url": f"{base}/webhook/{cid}/{cur['key']}" if cur else "",
                         "fields": [{"key": k, "label": lb, "secret": sec, "has": bool(cfg.get(k)), "value": cfg.get(k, "") if not sec else ""}
                                    for k, lb, sec in meta["fields"]]})
    return _Jinja(_INTEG_HTML, autoescape=True).render(channels=channels, action=action, hidden=hidden)


def integrations_save(c, me, base, channel, form):
    """บันทึกการเชื่อมต่อ (ใช้ร่วมกัน)  คืน (ok, ข้อความ)"""
    if not chan_save(c, me["username"], channel, {k: str(v) for k, v in form.items()}, enabled=bool(form.get("enabled"))):
        return False, "ช่องทางไม่ถูกต้อง"
    note = "บันทึกการเชื่อมต่อแล้ว"
    if channel == "telegram":
        cur = chan_get(c, me["username"], "telegram")
        if cur and cur["enabled"]:
            ok, err = telegram_set_webhook(cur["cfg"], f"{base}/webhook/telegram/{cur['key']}", cur["key"])
            note += " · ตั้ง Webhook ของ Telegram อัตโนมัติแล้ว ✅" if ok else f" · ตั้ง Webhook อัตโนมัติไม่สำเร็จ: {err}"
    return True, note


def public_base(base):
    """Render อยู่หลัง proxy จึงบังคับ https ถ้าไม่ใช่ localhost"""
    base = str(base).rstrip("/")
    if base.startswith("http://") and "localhost" not in base and "127.0.0.1" not in base:
        base = "https://" + base[len("http://"):]
    return base


# ============================================================ บัญชี / รับชำระ (ผู้ขาย <-> ผู้ซื้อ)
# ผู้ขาย = ผู้ใช้ที่คีย์บิล (Transactions.username)  ผู้ซื้อ = ลูกค้าของเขา หรือผู้ใช้ใต้สาย (customer_type='User')
# ค้างชำระ = (ยอดสุทธิที่ขาย - เงินรางวัลที่ต้องจ่าย) - รับชำระ   (บวก = ผู้ซื้อค้างผู้ขาย, ลบ = ผู้ขายต้องจ่ายผู้ซื้อ)

def _to_id(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _collect_sales(c, where, args):
    """รวมยอดจาก Transactions ตามเงื่อนไข -> list ของ dict (รวมกลุ่มตามเลข/ประเภท/สถานะ เพื่อลดจำนวนแถว)"""
    c.execute("SELECT username, COALESCE(customer_type,'Customer'), customer_id, COALESCE(lotto_name,''), draw_date, num, type, "
              "COALESCE(status,''), COALESCE(payout_rate,0), SUM(amount), SUM(COALESCE(discount,0)), SUM(COALESCE(net,0)), MIN(id) "
              f"FROM Transactions WHERE {where} GROUP BY 1,2,3,4,5,6,7,8,9", args)
    return [dict(seller=r[0], bt=r[1], bid=_to_id(r[2]), lotto=r[3], draw=r[4], num=r[5], ttype=r[6], status=r[7],
                 rate=float(r[8]), amt=float(r[9] or 0), disc=float(r[10] or 0), net=float(r[11] or 0), mid=r[12] or 0) for r in c.fetchall()]


def _draw_lookups(c):
    c.execute("SELECT draw_date, prize_1, bottom_2 FROM DrawResults")
    results = {r[0]: ((r[1] or "").strip(), (r[2] or "").strip()) for r in c.fetchall() if (r[1] or "").strip()}
    c.execute("SELECT draw_date, raw_num, status FROM BlockedNumbers")
    half = {}
    for d, n, st in c.fetchall():
        if n and st != "ปิดรับ":
            half.setdefault(d, set()).add(str(n).strip())
    return results, half


def _bucket(rows, results, half):
    """-> {(bt,bid,seller): {(lotto,draw): {...}}}"""
    out = {}
    for r in rows:
        res = find_result(results, r["draw"]) if results else None
        hs = find_result(half, r["draw"]) if half else None
        hs = set(hs or ())
        if r["status"] == "จ่ายครึ่ง":
            hs.add(str(r["num"]).strip())
        pay = row_payout(r["num"], r["ttype"], r["amt"], r["rate"], res[0], res[1], hs) if res else 0.0
        d = out.setdefault((r["bt"], r["bid"], r["seller"]), {}).setdefault((r["lotto"], r["draw"]),
            {"lotto": r["lotto"], "draw": r["draw"], "amount": 0.0, "disc": 0.0, "net": 0.0, "payout": 0.0, "has_result": bool(res), "mid": r["mid"]})
        d["amount"] += r["amt"]; d["disc"] += r["disc"]; d["net"] += r["net"]; d["payout"] += pay
        d["mid"] = min(d["mid"], r["mid"]) if d["mid"] else r["mid"]
    return out


def _apply_payments(draws, pays):
    """กระจายรับชำระเข้าแต่ละงวด: ระบุงวดก่อน -> รายหวย -> ยอดรวม (เก่าไปใหม่)  คืน (draws พร้อม paid/due, ยอดที่ไม่มีงวดรองรับ)"""
    for d in draws:
        d["profit"] = d["net"] - d["payout"]
        d["due"] = d["profit"]
        d["paid"] = 0.0
    extra = 0.0

    def put(subset, amt):
        nonlocal extra
        sign = 1 if amt > 0 else -1
        rest = abs(amt)
        for d in subset:
            room = max(d["due"] * sign, 0.0)
            take = min(rest, room)
            d["due"] -= take * sign; d["paid"] += take * sign; rest -= take
            if rest <= 1e-9:
                return
        if rest > 1e-9:
            if subset:
                subset[-1]["due"] -= rest * sign; subset[-1]["paid"] += rest * sign
            else:
                extra += rest * sign
    for order in ("draw", "lotto", "total"):
        for p in pays:
            if p["scope"] != order:
                continue
            amt = p["amount"] if p["direction"] == "receive" else -p["amount"]
            if order == "draw":
                sub = [d for d in draws if d["lotto"] == p["lotto"] and d["draw"] == p["draw"]]
            elif order == "lotto":
                sub = [d for d in draws if d["lotto"] == p["lotto"]]
            else:
                sub = draws
            put(sub, amt)
    return draws, extra


def _load_payments(c, seller):
    c.execute("SELECT id, buyer_type, buyer_id, direction, amount, scope, COALESCE(lotto_name,''), COALESCE(draw_date,''), note, "
              "COALESCE(credit_added,0), by_user, created_at, COALESCE(method,'') FROM Payments WHERE seller=%s AND NOT COALESCE(voided,FALSE) ORDER BY id", (seller,))
    return [dict(id=r[0], bt=r[1], bid=r[2], direction=r[3], amount=float(r[4] or 0), scope=r[5], lotto=r[6], draw=r[7], note=r[8] or "",
                 credit=float(r[9] or 0), by=r[10], at=r[11], method=r[12]) for r in c.fetchall()]


def account_summary(c, me):
    """สรุปบัญชีของ me  -> dict(sell=[คู่ค้าที่เราเป็นผู้ขาย], buy=[ผู้ขายที่ขายให้เรา], tot={...})"""
    results, half = _draw_lookups(c)
    pays = _load_payments(c, me["username"])
    sold = _bucket(_collect_sales(c, "username=%s", (me["username"],)), results, half)
    sell, tot = [], {"amount": 0.0, "net": 0.0, "payout": 0.0, "profit": 0.0, "paid": 0.0, "due": 0.0}
    for (bt, bid, _sl), dmap in sold.items():
        draws, extra = _apply_payments(sorted(dmap.values(), key=lambda d: d["mid"]), [p for p in pays if (p["bt"], p["bid"]) == (bt, bid)])
        t = {k: sum(d[k] for d in draws) for k in ("amount", "disc", "net", "payout", "profit", "paid", "due")}
        t["paid"] += extra; t["due"] -= extra
        name = get_target_name(c, bt, bid) if bid is not None else None
        sell.append({"key": f"{bt}:{bid}", "kind": bt, "name": name or f"{bt} #{bid}", "draws": draws, **t, "extra": extra,
                     "pending": sum(1 for d in draws if not d["has_result"])})
        for k in tot:
            tot[k] += t.get(k, 0.0)
    sell.sort(key=lambda r: (-abs(r["due"]), r["name"]))
    bought = _bucket(_collect_sales(c, "COALESCE(customer_type,'Customer')='User' AND customer_id=%s", (str(me["id"]),)), results, half)
    buy = []
    for (bt, bid, seller), dmap in bought.items():
        c2 = c
        c2.execute("SELECT id, buyer_type, buyer_id, direction, amount, scope, COALESCE(lotto_name,''), COALESCE(draw_date,''), note, "
                   "COALESCE(credit_added,0), by_user, created_at FROM Payments WHERE seller=%s AND buyer_type='User' AND buyer_id=%s "
                   "AND NOT COALESCE(voided,FALSE) ORDER BY id", (seller, me["id"]))
        bp = [dict(id=r[0], bt=r[1], bid=r[2], direction=r[3], amount=float(r[4] or 0), scope=r[5], lotto=r[6], draw=r[7], note=r[8] or "",
                   credit=float(r[9] or 0), by=r[10], at=r[11]) for r in c2.fetchall()]
        draws, extra = _apply_payments(sorted(dmap.values(), key=lambda d: d["mid"]), bp)
        t = {k: sum(d[k] for d in draws) for k in ("amount", "disc", "net", "payout", "profit", "paid", "due")}
        buy.append({"seller": seller, "draws": draws, **t, "paid": t["paid"] + extra, "due": t["due"] - extra})
    return {"sell": sell, "buy": buy, "tot": tot, "pays": pays}


_PAY_METHODS = {"cash": "เงินสด", "transfer": "โอน", "other": "อื่นๆ"}


def _pay_insert(c, me, kind, bid, direction, amount, scope, lotto, draw, note, method, add_credit):
    """บันทึกรายการรับ/จ่าย 1 รายการ (ใช้ร่วมกันทุกทาง)  คืน (id, เครดิตที่เพิ่ม)"""
    credit_add = amount if (direction == "receive" and add_credit and credit_enabled(c, kind, bid)) else 0.0
    method = method if method in _PAY_METHODS else ""
    c.execute("INSERT INTO Payments (seller, buyer_type, buyer_id, direction, amount, scope, lotto_name, draw_date, note, credit_added, by_user, created_at, method) "
              "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
              (me["username"], kind, bid, direction, round(amount, 2), scope, lotto, draw, str(note or "")[:200], credit_add, me["username"],
               get_thai_time().strftime("%Y-%m-%d %H:%M:%S"), method))
    pid = c.fetchone()[0]
    if credit_add:
        c.execute(f"SELECT 1 FROM {_acct_table(kind)} WHERE id=%s FOR UPDATE", (bid,))
        _ledger(c, kind, bid, credit_add, "payment", None, f"รับชำระ #{pid} จาก {me['username']}", me["username"])
    return pid, credit_add


def account_pay(c, me, form):
    """บันทึกรับชำระ/จ่ายเงิน  คืน (ok, ข้อความ)"""
    try:
        kind, bid = str(form.get("target", "")).split(":", 1)
        bid = int(bid)
        assert kind in ("User", "Customer")
        amount = round(float(form.get("amount") or 0), 2)
    except (ValueError, AssertionError):
        return False, "ข้อมูลไม่ถูกต้อง"
    if amount <= 0 or amount > 1e9:
        return False, "จำนวนเงินต้องมากกว่า 0"
    direction = "pay" if form.get("direction") == "pay" else "receive"
    scope = form.get("scope") if form.get("scope") in ("total", "lotto", "draw") else "total"
    lotto = draw = ""
    if scope in ("lotto", "draw"):
        lotto, _, draw = str(form.get("scope_key", "")).partition("||")
        if not lotto or (scope == "draw" and not draw):
            return False, "กรุณาเลือกหวย/งวดที่ชำระ"
    c.execute("SELECT 1 FROM Transactions WHERE username=%s AND COALESCE(customer_type,'Customer')=%s AND CAST(customer_id AS TEXT)=%s LIMIT 1",
              (me["username"], kind, str(bid)))
    if not c.fetchone():
        return False, "ไม่พบรายการซื้อ-ขายกับบัญชีนี้"
    name = get_target_name(c, kind, bid) or f"{kind} #{bid}"
    pid, credit_add = _pay_insert(c, me, kind, bid, direction, amount, scope, lotto, draw, form.get("note", ""), form.get("method", ""), bool(form.get("add_credit")))
    what = "รับชำระจาก" if direction == "receive" else "จ่ายเงินให้"
    log_action(c, me, "pay_" + direction, f"#{pid}", f"{what} {name} · ขอบเขต {scope} {lotto} {draw} · {_PAY_METHODS.get(form.get('method', ''), '-')} · {str(form.get('note', ''))[:80]}", amount)
    msg = f"บันทึก{what} {name} {amount:,.2f} บาทแล้ว (เลขที่รายการ #{pid})"
    if credit_add:
        msg += f" · เพิ่มเครดิตคืนให้ {credit_add:,.2f}"
    elif direction == "receive" and form.get("add_credit"):
        msg += " · (บัญชีนี้ไม่ได้เปิดระบบเครดิต จึงไม่เพิ่มเครดิต)"
    return True, msg


def _form_list(form, key):
    try:
        return [str(v) for v in form.getlist(key)]
    except AttributeError:
        v = form.get(key)
        return [str(v)] if v else []


def account_clear(c, me, form):
    """เคลียร์ยอด: op=clear (ทุกงวดที่ออกผลแล้วของ 1 ราย) | clear_draw (งวดเดียว) | bulk (หลายรายที่ติ๊ก)
    บันทึกเป็นรายการรับ/จ่ายรายงวด (งวดที่ยังไม่ออกผลจะข้าม)  คืน (ok, ข้อความ)"""
    op = form.get("op")
    data = account_summary(c, me)
    by_key = {r["key"]: r for r in data["sell"]}
    if op == "bulk":
        keys = _form_list(form, "targets")
    else:
        keys = [str(form.get("target", ""))]
    keys = [k for k in dict.fromkeys(keys) if k in by_key]
    if not keys:
        return False, "ไม่พบรายการที่จะเคลียร์"
    only = None
    if op == "clear_draw":
        only = str(form.get("scope_key", ""))
        if "||" not in only:
            return False, "กรุณาเลือกงวด"
    batch = get_thai_time().strftime("เคลียร์ยอด %d/%m %H:%M")
    n_recv = n_pay = n_skip = 0
    s_recv = s_pay = 0.0
    for k in keys:
        r = by_key[k]
        kind, _, bid = k.partition(":")
        if not bid.lstrip("-").isdigit():
            n_skip += 1
            continue
        for d in r["draws"]:
            if only is not None and f"{d['lotto']}||{d['draw']}" != only:
                continue
            if not d["has_result"]:
                n_skip += 1
                continue
            due = round(d["due"], 2)
            if abs(due) < 0.01:
                continue
            direction = "receive" if due > 0 else "pay"
            pid, _cr = _pay_insert(c, me, kind, int(bid), direction, abs(due), "draw", d["lotto"], d["draw"], batch, form.get("method", ""), bool(form.get("add_credit")))
            log_action(c, me, "pay_clear", f"#{pid}", f"{'รับ' if direction == 'receive' else 'จ่าย'} {r['name']} · {d['lotto']} {d['draw']} · {batch}", abs(due))
            if direction == "receive":
                n_recv += 1; s_recv += abs(due)
            else:
                n_pay += 1; s_pay += abs(due)
    if not (n_recv or n_pay):
        return False, "ไม่มียอดค้างที่เคลียร์ได้" + (f" (ข้ามงวดที่รอผล {n_skip} งวด)" if n_skip else "")
    msg = f"เคลียร์ยอดแล้ว: รับ {s_recv:,.2f} ({n_recv} รายการ) · จ่าย {s_pay:,.2f} ({n_pay} รายการ) · สุทธิ {s_recv - s_pay:+,.2f}"
    if n_skip:
        msg += f" · ข้ามงวดที่รอผล {n_skip} งวด"
    return True, msg


def account_void(c, me, pay_id, reason=""):
    """ยกเลิกรายการรับชำระ (ย้อนเครดิตที่เพิ่มไว้ด้วย) พร้อมบันทึกผู้ยกเลิก/เวลา/เหตุผล"""
    c.execute("SELECT seller, buyer_type, buyer_id, credit_added, COALESCE(voided,FALSE) FROM Payments WHERE id=%s FOR UPDATE", (pay_id,))
    r = c.fetchone()
    if not r:
        return False, "ไม่พบรายการ"
    if r[0] != me["username"] and me["role"] != "Admin":
        return False, "ยกเลิกได้เฉพาะรายการที่คุณบันทึก"
    if r[4]:
        return False, "รายการนี้ถูกยกเลิกไปแล้ว"
    c.execute("UPDATE Payments SET voided=TRUE, voided_by=%s, voided_at=%s, void_note=%s WHERE id=%s",
              (me["username"], get_thai_time().strftime("%Y-%m-%d %H:%M:%S"), str(reason or "")[:200], pay_id))
    if float(r[3] or 0) > 0:
        _ledger(c, r[1], r[2], -float(r[3]), "adjust", None, f"ยกเลิกรับชำระ #{pay_id}", me["username"])
    log_action(c, me, "pay_void", f"#{pay_id}", f"ยกเลิกรายการรับ/จ่าย · เหตุผล: {str(reason or '-')[:100]}")
    return True, f"ยกเลิกรายการ #{pay_id} แล้ว" + (" (หักเครดิตที่เพิ่มไว้คืน)" if float(r[3] or 0) > 0 else "")


def account_bills(c, me, kind, bid, results, half, cap=4000):
    """บิล/เลขทุกรายการของคู่ค้า 1 ราย จัดตามงวด  -> {(lotto,draw): [bill...]}  (ใช้ตรวจสอบย้อนกลับ)"""
    where = "username=%s AND COALESCE(customer_type,'Customer')=%s AND "
    args = [me["username"], kind]
    if bid is None:
        where += "customer_id IS NULL"
    else:
        where += "customer_id=%s"
        args.append(bid)
    c.execute("SELECT id, COALESCE(bill_no,''), COALESCE(timestamp,''), COALESCE(lotto_name,''), draw_date, num, type, COALESCE(status,''), "
              f"COALESCE(payout_rate,0), COALESCE(amount,0), COALESCE(discount,0), COALESCE(net,0) FROM Transactions WHERE {where} ORDER BY id LIMIT {cap + 1}", tuple(args))
    rows = c.fetchall()
    truncated = len(rows) > cap
    out = {}
    for (_i, bn, ts, lotto, draw, num, tt, status, rate, amt, disc, net) in rows[:cap]:
        res = find_result(results, draw) if results else None
        hs = set(find_result(half, draw) or ()) if half else set()
        if status == "จ่ายครึ่ง":
            hs.add(str(num).strip())
        pay = row_payout(num, tt, float(amt), float(rate), res[0], res[1], hs) if res else 0.0
        bills = out.setdefault((lotto, draw), {})
        b = bills.setdefault(bn or "(ไม่มีเลขบิล)", {"bill_no": bn or "(ไม่มีเลขบิล)", "time": ts, "rows": [], "amount": 0.0, "net": 0.0, "payout": 0.0})
        b["rows"].append({"num": num, "type": tt, "amt": float(amt), "net": float(net), "pay": pay, "half": status == "จ่ายครึ่ง"})
        b["amount"] += float(amt); b["net"] += float(net); b["payout"] += pay
    return {k: list(v.values()) for k, v in out.items()}, truncated


def _all_payments(c, me, limit=300):
    """ประวัติรับ/จ่ายทั้งหมด (รวมที่ยกเลิก) พร้อมชื่อคู่ค้า"""
    c.execute("SELECT id, buyer_type, buyer_id, direction, amount, scope, COALESCE(lotto_name,''), COALESCE(draw_date,''), note, COALESCE(credit_added,0), "
              "by_user, created_at, COALESCE(method,''), COALESCE(voided,FALSE), COALESCE(voided_by,''), COALESCE(voided_at,''), COALESCE(void_note,'') "
              f"FROM Payments WHERE seller=%s ORDER BY id DESC LIMIT {int(limit)}", (me["username"],))
    names = {}
    out = []
    for r in c.fetchall():
        k = (r[1], r[2])
        if k not in names:
            names[k] = get_target_name(c, r[1], r[2]) or f"{r[1]} #{r[2]}"
        out.append(dict(id=r[0], key=f"{r[1]}:{r[2]}", name=names[k], direction=r[3], amount=float(r[4] or 0), scope=r[5], lotto=r[6], draw=r[7],
                        note=r[8] or "", credit=float(r[9] or 0), by=r[10], at=r[11], method=_PAY_METHODS.get(r[12], ""), voided=bool(r[13]),
                        voided_by=r[14], voided_at=r[15], void_note=r[16]))
    return out


def account_audit(c, me, data):
    """ตรวจสอบความถูกต้องของยอด: เทียบยอดจากฐานข้อมูลโดยตรงกับยอดที่หน้าบัญชีรวมได้"""
    checks = []
    sell = data["sell"]
    c.execute("SELECT COALESCE(SUM(amount),0), COALESCE(SUM(discount),0), COALESCE(SUM(net),0), COUNT(*), COUNT(DISTINCT bill_no) FROM Transactions WHERE username=%s", (me["username"],))
    db_amt, db_disc, db_net, db_rows, db_bills = [float(x or 0) for x in c.fetchone()]
    s_amt = sum(r["amount"] for r in sell); s_disc = sum(r["disc"] for r in sell); s_net = sum(r["net"] for r in sell)

    def chk(label, a, b, note="", tol=0.01):
        checks.append({"label": label, "a": a, "b": b, "ok": abs(a - b) <= tol, "note": note})
    chk("ยอดซื้อรวม: ฐานข้อมูลตรง vs ที่รวมในหน้านี้", db_amt, s_amt)
    chk("ส่วนลดรวม: ฐานข้อมูลตรง vs ที่รวมในหน้านี้", db_disc, s_disc)
    chk("ยอดสุทธิรวม: ฐานข้อมูลตรง vs ที่รวมในหน้านี้", db_net, s_net)
    c.execute("SELECT COALESCE(SUM(CASE WHEN direction='receive' THEN amount ELSE -amount END),0) FROM Payments WHERE seller=%s AND NOT COALESCE(voided,FALSE)", (me["username"],))
    db_paid = float(c.fetchone()[0] or 0)
    chk("รับ−จ่ายสุทธิ: ตารางรับชำระ vs ยอดชำระที่นำไปหักในหน้านี้", db_paid, data["tot"]["paid"], "ถ้าไม่ตรง แปลว่ามีเงินที่ไม่ได้ถูกนำไปหักกับงวดใด")
    chk("กำไร − ชำระแล้ว = ค้าง (ทุกราย)", data["tot"]["profit"] - data["tot"]["paid"], data["tot"]["due"])
    keys = {r["key"] for r in sell}
    orphan = [p for p in data["pays"] if f"{p['bt']}:{p['bid']}" not in keys]
    checks.append({"label": "รายการรับ/จ่ายที่ไม่มีบิลขายรองรับ (ควรเป็น 0)", "a": float(len(orphan)), "b": 0.0, "ok": not orphan, "note": "", "count": True})
    over = [r["name"] for r in sell if r["paid"] != 0 and abs(r["paid"]) > abs(r["profit"]) + 0.01 and r["profit"] * r["paid"] >= 0]
    checks.append({"label": "ชำระเกินยอดที่ควรได้/ต้องจ่าย (ควรเป็น 0)", "a": float(len(over)), "b": 0.0, "ok": not over, "note": ", ".join(over[:5]), "count": True})
    pend = sum(r["pending"] for r in sell)
    checks.append({"label": "งวดที่ยังไม่ออกผล (ยอดจ่ายรางวัลยังเป็น 0 จึงยังเคลียร์ไม่ได้)", "a": float(pend), "b": 0.0, "ok": pend == 0, "note": "", "count": True, "warn": True})
    c.execute("SELECT COUNT(*) FROM Payments WHERE seller=%s AND COALESCE(voided,FALSE)", (me["username"],))
    voided = c.fetchone()[0] or 0
    return {"checks": checks, "rows": int(db_rows), "bills": int(db_bills), "voided": int(voided), "all_ok": all(k["ok"] or k.get("warn") for k in checks)}


def account_export_csv(c, me):
    """ส่งออก CSV (สรุปรายงวด + ประวัติรับ/จ่าย) เพื่อตรวจสอบนอกระบบ"""
    data = account_summary(c, me)
    s = io.StringIO()
    w = csv.writer(s)
    w.writerow(["# สรุปบัญชีรายคู่ค้า/รายงวด", me["username"], get_thai_time().strftime("%Y-%m-%d %H:%M:%S"), BUILD])
    w.writerow(["คู่ค้า", "ประเภท", "หวย", "งวด", "ออกผลแล้ว", "ยอดซื้อ", "ส่วนลด", "สุทธิ", "จ่ายรางวัล", "กำไร/ขาดทุน", "ชำระแล้ว", "ค้าง(+ค้างรับ/-ต้องจ่าย)"])
    for r in data["sell"]:
        for d in r["draws"]:
            w.writerow([r["name"], "ลูกค้า" if r["kind"] == "Customer" else "สายงาน", d["lotto"], d["draw"], "ใช่" if d["has_result"] else "รอผล",
                        round(d["amount"], 2), round(d["disc"], 2), round(d["net"], 2), round(d["payout"], 2), round(d["profit"], 2), round(d["paid"], 2), round(d["due"], 2)])
    t = data["tot"]
    w.writerow(["รวมทั้งหมด", "", "", "", "", round(t["amount"], 2), "", round(t["net"], 2), round(t["payout"], 2), round(t["profit"], 2), round(t["paid"], 2), round(t["due"], 2)])
    w.writerow([])
    w.writerow(["# ประวัติรับ/จ่าย"])
    w.writerow(["เลขที่", "เวลา", "คู่ค้า", "รายการ", "จำนวน", "ชำระเป็น", "ช่องทาง", "เครดิตที่เพิ่ม", "หมายเหตุ", "ผู้บันทึก", "สถานะ", "ผู้ยกเลิก", "เวลายกเลิก", "เหตุผลยกเลิก"])
    for p in _all_payments(c, me, 5000)[::-1]:
        sc = {"total": "ยอดรวม", "lotto": "หวย " + p["lotto"], "draw": f"{p['lotto']} {p['draw']}"}.get(p["scope"], p["scope"])
        w.writerow([p["id"], p["at"], p["name"], "รับชำระ" if p["direction"] == "receive" else "จ่ายเงิน", p["amount"], sc, p["method"], p["credit"], p["note"],
                    p["by"], "ยกเลิกแล้ว" if p["voided"] else "ใช้งาน", p["voided_by"], p["voided_at"], p["void_note"]])
    return ("﻿" + s.getvalue()).encode("utf-8")


_ACCT_HTML = """
<style>
@media print{ .no-print, nav, .navbar, footer {display:none!important} .print-only{display:block!important} body{background:#fff!important} }
.print-only{display:none}
.acct-card{border:1px solid #dee2e6;border-radius:.5rem;background:#fff;padding:.5rem .6rem}
.acct-sub td{background:#f8f9fa}
</style>
{% macro drawtbl(r, act, cpkey) %}
<div class="table-responsive"><table class="table table-sm table-bordered text-center align-middle mb-1 bg-white">
  <thead class="table-secondary"><tr><th>หวย</th><th>งวด</th><th>ยอดซื้อ</th><th>ส่วนลด</th><th>สุทธิ</th><th>จ่ายรางวัล</th><th>กำไร/ขาดทุน</th><th>ชำระแล้ว</th><th>ค้าง</th><th class="no-print"></th></tr></thead>
  <tbody>{% for d in r.draws %}<tr>
    <td>{{ d.lotto or '-' }}</td><td>{{ d.draw }}{% if not d.has_result %} <span class="badge bg-secondary">รอผล</span>{% endif %}</td>
    <td>{{ "{:,.2f}".format(d.amount) }}</td><td>{{ "{:,.2f}".format(d.disc) }}</td><td>{{ "{:,.2f}".format(d.net) }}</td>
    <td class="text-danger">{{ "{:,.2f}".format(d.payout) }}</td>
    <td class="{{ 'text-success' if d.profit >= 0 else 'text-danger' }}">{{ "{:+,.2f}".format(d.profit) }}</td>
    <td>{{ "{:,.2f}".format(d.paid) }}</td>
    <td class="fw-bold {{ 'text-danger' if d.due > 0.004 else ('text-primary' if d.due < -0.004 else 'text-muted') }}">{{ "{:,.2f}".format(d.due) }}</td>
    <td class="no-print">{% if d.has_result and d.due|abs > 0.004 %}
      <form method="POST" action="{{ action }}" class="m-0" onsubmit="return confirm('{{ 'รับ' if d.due > 0 else 'จ่าย' }}เงิน {{ r.name }} {{ '{:,.2f}'.format(d.due|abs) }} บาท (งวด {{ d.draw }}) ?')">
        {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
        <input type="hidden" name="op" value="clear_draw"><input type="hidden" name="target" value="{{ r.key }}"><input type="hidden" name="scope_key" value="{{ d.lotto }}||{{ d.draw }}">
        <input type="hidden" name="add_credit" value="1">{% if cpkey %}<input type="hidden" name="cp" value="{{ cpkey }}">{% endif %}
        <button class="btn btn-sm {{ 'btn-success' if d.due > 0 else 'btn-warning' }} py-0">{{ 'รับเต็ม' if d.due > 0 else 'จ่ายเต็ม' }}</button></form>
      {% elif d.has_result %}<span class="text-success small">✔ เคลียร์แล้ว</span>{% endif %}</td></tr>{% endfor %}</tbody>
</table></div>
{% endmacro %}

<div class="container-fluid my-3" style="max-width:1250px">
  <div class="d-flex flex-wrap justify-content-between align-items-center mb-2 no-print">
    <h3 class="fw-bold text-primary mb-0">📒 บัญชี / เคลียร์ยอดซื้อ-ขาย</h3>
    <div class="d-flex gap-2">
      <a class="btn btn-sm btn-outline-secondary" href="{{ export_url }}">⬇️ ส่งออก CSV</a>
      <button type="button" class="btn btn-sm btn-outline-secondary" onclick="window.print()">🖨️ พิมพ์</button>
    </div>
  </div>
  <div class="print-only mb-2"><b>ใบแจ้งยอดบัญชี</b> · ผู้ขาย: {{ me_name }} · พิมพ์เมื่อ {{ now }}</div>

  {% if detail %}
  <a href="{{ page }}{{ qs0 }}" class="btn btn-sm btn-outline-secondary mb-2 no-print">← กลับสรุปรวม</a>
  <div class="card shadow-sm mb-3"><div class="card-body">
    <h5 class="fw-bold">{{ detail.name }} <span class="badge bg-secondary">{{ 'ลูกค้า' if detail.kind == 'Customer' else 'ผู้ใช้/สายงาน' }}</span></h5>
    <div class="row text-center g-2 mb-2">
      <div class="col"><div class="border rounded p-2">ยอดขาย(สุทธิ)<br><b>{{ "{:,.2f}".format(detail.net) }}</b></div></div>
      <div class="col"><div class="border rounded p-2">จ่ายรางวัล<br><b class="text-danger">{{ "{:,.2f}".format(detail.payout) }}</b></div></div>
      <div class="col"><div class="border rounded p-2">กำไร/ขาดทุน<br><b class="{{ 'text-success' if detail.profit >= 0 else 'text-danger' }}">{{ "{:+,.2f}".format(detail.profit) }}</b></div></div>
      <div class="col"><div class="border rounded p-2">ชำระแล้ว<br><b>{{ "{:,.2f}".format(detail.paid) }}</b></div></div>
      <div class="col"><div class="border rounded p-2 {{ 'bg-warning-subtle' if detail.due|abs > 0.004 }}">{{ 'ค้างชำระ (เขาต้องจ่ายเรา)' if detail.due >= 0 else 'เราต้องจ่ายเขา' }}<br><b class="fs-5">{{ "{:,.2f}".format(detail.due|abs) }}</b></div></div>
    </div>
    {{ drawtbl(detail, true, detail.key) }}
    <div class="small text-muted">ตรวจยอด: ผลรวมค้างรายงวด = {{ "{:,.2f}".format(detail.draw_due_sum) }}{% if detail.extra %} · เงินที่ไม่มีงวดรองรับ {{ "{:,.2f}".format(detail.extra) }}{% endif %} →
      ค้างรวม {{ "{:,.2f}".format(detail.due) }} {% if (detail.draw_due_sum - detail.extra - detail.due)|abs < 0.01 %}<span class="text-success">✔ ตรงกัน</span>{% else %}<span class="text-danger">✘ ไม่ตรง</span>{% endif %}</div>
  </div></div>

  <div class="card shadow-sm mb-3 border-success no-print"><div class="card-body">
    <h6 class="fw-bold">💵 บันทึกรับชำระ / จ่ายเงิน</h6>
    <form method="POST" action="{{ action }}" class="row g-2 align-items-end">
      {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
      <input type="hidden" name="target" value="{{ detail.key }}"><input type="hidden" name="cp" value="{{ detail.key }}">
      <div class="col-md-2"><label class="form-label small mb-0">รายการ</label>
        <select name="direction" class="form-select form-select-sm"><option value="receive" {{ 'selected' if detail.due >= 0 }}>รับชำระจากเขา</option><option value="pay" {{ 'selected' if detail.due < 0 }}>จ่ายเงินให้เขา</option></select></div>
      <div class="col-md-2"><label class="form-label small mb-0">จำนวนเงิน</label>
        <div class="input-group input-group-sm"><input type="number" step="0.01" min="0.01" name="amount" id="payAmt" class="form-control" required>
        <button type="button" class="btn btn-outline-secondary" onclick="document.getElementById('payAmt').value='{{ '%.2f'|format(detail.due|abs) }}'">เต็มยอด</button></div></div>
      <div class="col-md-2"><label class="form-label small mb-0">ช่องทาง</label>
        <select name="method" class="form-select form-select-sm"><option value="cash">เงินสด</option><option value="transfer">โอน</option><option value="other">อื่นๆ</option></select></div>
      <div class="col-md-3"><label class="form-label small mb-0">ชำระเป็น</label>
        <select name="scope" id="payScope" class="form-select form-select-sm" onchange="payScopeChg()">
          <option value="total">ยอดรวมทั้งหมด (ตัดงวดเก่าก่อน)</option><option value="lotto">รายหวย</option><option value="draw">รายงวด</option></select></div>
      <div class="col-md-3" id="scopeKeyBox" style="display:none"><label class="form-label small mb-0">เลือก</label>
        <select name="scope_key" id="scopeKey" class="form-select form-select-sm"></select></div>
      <div class="col-md-3"><label class="form-label small mb-0">หมายเหตุ</label><input type="text" name="note" maxlength="200" class="form-control form-control-sm"></div>
      <div class="col-12 d-flex flex-wrap gap-3 align-items-center">
        <div class="form-check"><input class="form-check-input" type="checkbox" name="add_credit" value="1" id="addCr" checked>
          <label class="form-check-label small" for="addCr">โอนยอดที่รับชำระเป็นเครดิตคืนให้ผู้ซื้อ (เฉพาะ "รับชำระ" และบัญชีที่เปิดระบบเครดิต)</label></div>
        <button type="submit" name="op" value="pay" class="btn btn-success btn-sm fw-bold px-4">บันทึก</button>
        {% if detail.draws|selectattr('has_result')|list and detail.due|abs > 0.004 %}
        <button type="submit" name="op" value="clear" class="btn btn-outline-success btn-sm" formnovalidate onclick="document.getElementById('payAmt').removeAttribute('required');return confirm('เคลียร์ทุกงวดที่ออกผลแล้วของ {{ detail.name }} ?')">⚡ เคลียร์ทุกงวดที่ออกผลแล้ว</button>
        {% endif %}
      </div>
    </form>
    <script>
    var LOTTOS={{ lottos|tojson }}, DRAWS={{ draws_opt|tojson }};
    function payScopeChg(){var s=document.getElementById('payScope').value,b=document.getElementById('scopeKeyBox'),k=document.getElementById('scopeKey');
      k.innerHTML='';if(s==='total'){b.style.display='none';return;}b.style.display='';
      (s==='lotto'?LOTTOS:DRAWS).forEach(function(o){var e=document.createElement('option');e.value=o[0];e.textContent=o[1];k.appendChild(e);});}
    </script>
  </div></div>

  <h6 class="fw-bold">🧾 บิลและเลขที่ซื้อ (ตรวจย้อนกลับได้ทุกรายการ)</h6>
  {% for d in detail.draws %}
  <details class="mb-2 border rounded bg-white" {{ 'open' if loop.first and detail.draws|length == 1 }}>
    <summary class="px-2 py-1 fw-bold" style="cursor:pointer">{{ d.lotto or '-' }} · งวด {{ d.draw }} <span class="small fw-normal text-muted">— {{ bills.get((d.lotto, d.draw), [])|length }} บิล · สุทธิ {{ "{:,.2f}".format(d.net) }} · จ่ายรางวัล {{ "{:,.2f}".format(d.payout) }}</span></summary>
    <div class="p-2">
    {% for b in bills.get((d.lotto, d.draw), []) %}
      <details class="border rounded mb-1 px-2"><summary class="small" style="cursor:pointer"><b>{{ b.bill_no }}</b> · {{ b.time }} · {{ b.rows|length }} รายการ · ยอด {{ "{:,.0f}".format(b.amount) }} · สุทธิ {{ "{:,.2f}".format(b.net) }}{% if b.payout %} · <span class="text-danger">ถูกรางวัล {{ "{:,.2f}".format(b.payout) }}</span>{% endif %}</summary>
        <table class="table table-sm table-bordered text-center mb-1"><thead class="table-light"><tr><th>เลข</th><th>ประเภท</th><th>ยอด</th><th>สุทธิ</th><th>รางวัล</th></tr></thead>
        <tbody>{% for x in b.rows %}<tr class="{{ 'table-danger' if x.pay }}"><td>{{ x.num }}{% if x.half %} <span class="badge bg-info">จ่ายครึ่ง</span>{% endif %}</td><td>{{ x.type }}</td><td>{{ "{:,.0f}".format(x.amt) }}</td><td>{{ "{:,.2f}".format(x.net) }}</td><td>{{ "{:,.2f}".format(x.pay) if x.pay else '-' }}</td></tr>{% endfor %}</tbody></table>
      </details>
    {% else %}<div class="text-muted small">ไม่พบบิล</div>{% endfor %}
    </div>
  </details>
  {% endfor %}
  {% if bills_truncated %}<div class="alert alert-warning small">แสดงรายการสูงสุด 4,000 แถวแรก (ยอดรวมด้านบนยังคำนวณจากข้อมูลครบทุกแถว)</div>{% endif %}

  <h6 class="fw-bold mt-3">📜 ประวัติรับ/จ่ายของ {{ detail.name }}</h6>
  {{ histtbl(pays, false) }}

  {% else %}

  <form method="GET" action="{{ page }}" class="card card-body shadow-sm mb-3 no-print">
    {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
    <div class="row g-2 align-items-end">
      <div class="col-md-3"><label class="form-label small mb-0">ค้นหาชื่อ</label><input name="q" value="{{ flt.q }}" class="form-control form-control-sm" placeholder="ชื่อลูกค้า/สายงาน"></div>
      <div class="col-md-2"><label class="form-label small mb-0">ประเภท</label><select name="kind" class="form-select form-select-sm">
        <option value="">ทั้งหมด</option><option value="Customer" {{ 'selected' if flt.kind == 'Customer' }}>ลูกค้า</option><option value="User" {{ 'selected' if flt.kind == 'User' }}>สายงาน</option></select></div>
      <div class="col-md-2"><label class="form-label small mb-0">สถานะ</label><select name="st" class="form-select form-select-sm">
        {% for v, t in [('', 'ทั้งหมด'), ('recv', 'ค้างรับ (เขาต้องจ่ายเรา)'), ('pay', 'ต้องจ่าย (เราต้องจ่ายเขา)'), ('due', 'มียอดค้างทั้งหมด'), ('clear', 'เคลียร์แล้ว'), ('pending', 'มีงวดรอผล')] %}
        <option value="{{ v }}" {{ 'selected' if flt.st == v }}>{{ t }}</option>{% endfor %}</select></div>
      <div class="col-md-2"><label class="form-label small mb-0">หวย</label><select name="lt" class="form-select form-select-sm"><option value="">ทั้งหมด</option>
        {% for l in all_lottos %}<option value="{{ l }}" {{ 'selected' if flt.lt == l }}>{{ l or '(ไม่ระบุ)' }}</option>{% endfor %}</select></div>
      <div class="col-md-2"><label class="form-label small mb-0">งวด</label><select name="df" class="form-select form-select-sm"><option value="">ทั้งหมด</option>
        {% for dd in all_draws %}<option value="{{ dd }}" {{ 'selected' if flt.df == dd }}>{{ dd }}</option>{% endfor %}</select></div>
      <div class="col-md-1 d-grid"><button class="btn btn-primary btn-sm">กรอง</button></div>
    </div>
    {% if flt_on %}<div class="small mt-1">กำลังกรอง · <a href="{{ page }}{{ qs0 }}">ล้างตัวกรอง</a> · ตัวเลขด้านล่างคำนวณเฉพาะส่วนที่กรอง</div>{% endif %}
  </form>

  <div class="row text-center g-2 mb-2">
    <div class="col-6 col-md"><div class="acct-card">ยอดขาย (สุทธิ)<br><b class="fs-5">{{ "{:,.2f}".format(tot.net) }}</b></div></div>
    <div class="col-6 col-md"><div class="acct-card">จ่ายรางวัล<br><b class="fs-5 text-danger">{{ "{:,.2f}".format(tot.payout) }}</b></div></div>
    <div class="col-6 col-md"><div class="acct-card">กำไร/ขาดทุน<br><b class="fs-5 {{ 'text-success' if tot.profit >= 0 else 'text-danger' }}">{{ "{:+,.2f}".format(tot.profit) }}</b></div></div>
    <div class="col-6 col-md"><div class="acct-card">ชำระแล้ว (รับ−จ่าย)<br><b class="fs-5">{{ "{:,.2f}".format(tot.paid) }}</b></div></div>
  </div>
  <div class="row text-center g-2 mb-3">
    <div class="col-12 col-md-4"><div class="acct-card bg-success-subtle">ค้างรับ (ผู้ซื้อต้องจ่ายเรา)<br><b class="fs-5 text-success">{{ "{:,.2f}".format(tot.recv) }}</b> <span class="small text-muted">{{ tot.n_recv }} ราย</span></div></div>
    <div class="col-12 col-md-4"><div class="acct-card bg-danger-subtle">ต้องจ่าย (เราต้องจ่ายผู้ซื้อ)<br><b class="fs-5 text-danger">{{ "{:,.2f}".format(tot.pay) }}</b> <span class="small text-muted">{{ tot.n_pay }} ราย</span></div></div>
    <div class="col-12 col-md-4"><div class="acct-card bg-warning-subtle">ยอดค้างสุทธิ<br><b class="fs-5">{{ "{:+,.2f}".format(tot.due) }}</b> <span class="small text-muted">({{ 'ได้เงินเข้า' if tot.due >= 0 else 'เงินออก' }})</span></div></div>
  </div>
  <div class="small text-muted mb-2">คำนวณจากบิลที่คุณคีย์ขาย (ลูกค้าและผู้ใช้ใต้สาย) และผลรางวัลที่บันทึกแล้ว · งวดที่ยังไม่ออกผลจะนับเงินรางวัลเป็น 0 (ติดป้าย "รอผล") และยังเคลียร์ไม่ได้</div>

  <h5 class="fw-bold mt-3">👥 บัญชีที่คุณเป็นผู้ขาย</h5>
  <form id="bulkForm" method="POST" action="{{ action }}" class="no-print d-flex flex-wrap gap-2 align-items-center mb-2"
        onsubmit="var n=document.querySelectorAll('.bulkChk:checked').length;if(!n){alert('ติ๊กเลือกรายที่จะเคลียร์ก่อน');return false;}return confirm('เคลียร์ยอด '+n+' ราย (เฉพาะงวดที่ออกผลแล้ว) ?');">
    {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
    <input type="hidden" name="op" value="bulk"><input type="hidden" name="add_credit" value="1">
    <select name="method" class="form-select form-select-sm" style="width:auto"><option value="cash">เงินสด</option><option value="transfer">โอน</option><option value="other">อื่นๆ</option></select>
    <button class="btn btn-success btn-sm fw-bold">⚡ เคลียร์ยอดที่เลือก</button>
    <span class="small text-muted">ระบบจะบันทึกรับ/จ่ายรายงวดให้พอดียอดค้างของแต่ละงวดที่ออกผลแล้ว (ยกเลิกย้อนหลังได้ในประวัติ)</span>
  </form>
  <div class="table-responsive"><table class="table table-sm table-hover table-bordered text-center align-middle bg-white">
    <thead class="table-dark"><tr><th class="no-print"><input type="checkbox" onclick="document.querySelectorAll('.bulkChk').forEach(function(x){x.checked=this.checked}.bind(this))"></th>
      <th>ชื่อ</th><th>ประเภท</th><th>ยอดซื้อ</th><th>ส่วนลด</th><th>สุทธิ</th><th>จ่ายรางวัล</th><th>กำไร/ขาดทุน</th><th>ชำระแล้ว</th><th>ค้าง</th><th>สถานะ</th><th class="no-print"></th></tr></thead>
    <tbody>{% for r in sell %}<tr>
      <td class="no-print"><input type="checkbox" class="bulkChk" name="targets" value="{{ r.key }}" form="bulkForm" {{ 'disabled' if r.due|abs < 0.004 }}></td>
      <td class="text-start fw-bold">{{ r.name }}{% if r.pending %} <span class="badge bg-secondary">รอผล {{ r.pending }}</span>{% endif %}</td>
      <td>{{ 'ลูกค้า' if r.kind == 'Customer' else 'สายงาน' }}</td>
      <td>{{ "{:,.2f}".format(r.amount) }}</td><td>{{ "{:,.2f}".format(r.disc) }}</td><td>{{ "{:,.2f}".format(r.net) }}</td>
      <td class="text-danger">{{ "{:,.2f}".format(r.payout) }}</td>
      <td class="{{ 'text-success' if r.profit >= 0 else 'text-danger' }}">{{ "{:+,.2f}".format(r.profit) }}</td>
      <td>{{ "{:,.2f}".format(r.paid) }}</td>
      <td class="fw-bold {{ 'text-danger' if r.due > 0.004 else ('text-primary' if r.due < -0.004 else 'text-muted') }}">{{ "{:,.2f}".format(r.due) }}</td>
      <td>{% if r.due > 0.004 %}<span class="badge bg-success">ค้างรับ</span>{% elif r.due < -0.004 %}<span class="badge bg-danger">ต้องจ่าย</span>{% else %}<span class="badge bg-light text-dark border">เคลียร์แล้ว</span>{% endif %}</td>
      <td class="no-print text-nowrap">
        <button type="button" class="btn btn-sm btn-outline-secondary py-0" onclick="var t=document.getElementById('sub{{ loop.index }}');t.style.display=t.style.display==='none'?'':'none'">งวด ▾</button>
        <a class="btn btn-sm btn-success py-0" href="{{ page }}?cp={{ r.key }}{{ qs }}">รายละเอียด/รับชำระ</a></td></tr>
      <tr id="sub{{ loop.index }}" class="acct-sub" style="display:none"><td colspan="12" class="text-start">{{ drawtbl(r, false, '') }}</td></tr>
    {% else %}<tr><td colspan="12" class="text-muted py-3">ไม่พบข้อมูล</td></tr>{% endfor %}</tbody></table></div>
  <div class="small text-muted">ค้างเป็น <b class="text-danger">บวก</b> = ผู้ซื้อค้างจ่ายเรา · <b class="text-primary">ลบ</b> = เราต้องจ่ายผู้ซื้อ (เช่น ถูกรางวัลมากกว่ายอดซื้อ)</div>

  {% if buy %}
  <h5 class="fw-bold mt-4">⬆️ บัญชีที่คุณเป็นผู้ซื้อ (ซื้อจาก upline)</h5>
  <div class="table-responsive"><table class="table table-sm table-bordered text-center align-middle bg-white">
    <thead class="table-light"><tr><th>ผู้ขาย</th><th>ยอดซื้อสุทธิ</th><th>รางวัลที่จะได้รับ</th><th>ผลต่าง (ได้/เสีย)</th><th>ชำระแล้ว</th><th>ค้าง</th></tr></thead>
    <tbody>{% for r in buy %}<tr><td class="fw-bold">{{ r.seller }}</td><td>{{ "{:,.2f}".format(r.net) }}</td><td class="text-success">{{ "{:,.2f}".format(r.payout) }}</td>
      <td class="{{ 'text-success' if r.payout - r.net >= 0 else 'text-danger' }}">{{ "{:+,.2f}".format(r.payout - r.net) }}</td>
      <td>{{ "{:,.2f}".format(r.paid) }}</td><td class="fw-bold">{{ "{:,.2f}".format(r.due) }} <span class="small text-muted">({{ 'คุณต้องจ่าย' if r.due > 0.004 else ('เขาต้องจ่ายคุณ' if r.due < -0.004 else 'เคลียร์แล้ว') }})</span></td></tr>{% endfor %}</tbody></table></div>
  {% endif %}

  <details class="card shadow-sm mt-4 mb-3 no-print" {{ 'open' if not audit.all_ok }}>
    <summary class="card-header fw-bold" style="cursor:pointer">🔍 ตรวจสอบความถูกต้องของบัญชี
      {% if audit.all_ok %}<span class="badge bg-success">ผ่านทุกข้อ</span>{% else %}<span class="badge bg-danger">พบข้อไม่ตรง</span>{% endif %}</summary>
    <div class="card-body">
      <div class="small text-muted mb-2">เทียบยอดที่หน้านี้รวมได้ กับยอดที่ดึงจากฐานข้อมูลโดยตรง (ทั้งหมด {{ audit.rows }} รายการ / {{ audit.bills }} บิล · รายการรับ/จ่ายที่ยกเลิกแล้ว {{ audit.voided }}) — ไม่ขึ้นกับตัวกรอง</div>
      <table class="table table-sm table-bordered align-middle mb-0"><thead class="table-light"><tr><th>รายการตรวจ</th><th class="text-end">ค่าที่ 1</th><th class="text-end">ค่าที่ 2</th><th>ผล</th></tr></thead>
      <tbody>{% for k in audit.checks %}<tr><td>{{ k.label }}{% if k.note %}<div class="small text-muted">{{ k.note }}</div>{% endif %}</td>
        <td class="text-end">{{ "{:,.0f}".format(k.a) if k.count else "{:,.2f}".format(k.a) }}</td><td class="text-end">{{ "{:,.0f}".format(k.b) if k.count else "{:,.2f}".format(k.b) }}</td>
        <td>{% if k.ok %}<span class="text-success">✔ ตรงกัน</span>{% elif k.warn %}<span class="text-warning">⚠ รอดำเนินการ</span>{% else %}<span class="text-danger">✘ ไม่ตรง</span>{% endif %}</td></tr>{% endfor %}</tbody></table>
    </div>
  </details>

  <h5 class="fw-bold mt-3">📜 ประวัติรับ/จ่ายทั้งหมด (ล่าสุด {{ pays|length }} รายการ)</h5>
  {{ histtbl(pays, true) }}
  {% endif %}
</div>
"""

_ACCT_MACROS = """
{% macro histtbl(pays, show_name) %}
<div class="table-responsive"><table class="table table-sm table-bordered text-center align-middle bg-white">
  <thead class="table-light"><tr><th>#</th><th>เวลา</th>{% if show_name %}<th>คู่ค้า</th>{% endif %}<th>รายการ</th><th>จำนวน</th><th>ชำระเป็น</th><th>ช่องทาง</th><th>เครดิตที่เพิ่ม</th><th>หมายเหตุ</th><th>ผู้บันทึก</th><th class="no-print"></th></tr></thead>
  <tbody>{% for p in pays %}<tr class="{{ 'text-decoration-line-through text-muted' if p.voided }}"><td>{{ p.id }}</td><td>{{ p.at }}</td>{% if show_name %}<td class="text-start"><a href="{{ page }}?cp={{ p.key }}{{ qs }}">{{ p.name }}</a></td>{% endif %}
    <td>{{ 'รับชำระ' if p.direction == 'receive' else 'จ่ายเงิน' }}</td><td class="fw-bold">{{ "{:,.2f}".format(p.amount) }}</td>
    <td>{{ {'total': 'ยอดรวม', 'lotto': 'รายหวย: ' ~ p.lotto, 'draw': 'งวด: ' ~ p.lotto ~ ' ' ~ p.draw}[p.scope] }}</td><td>{{ p.method or '-' }}</td>
    <td>{{ "{:,.2f}".format(p.credit) if p.credit else '-' }}</td><td>{{ p.note }}</td><td>{{ p.by }}</td>
    <td class="no-print">{% if p.voided %}<span class="small text-danger" style="text-decoration:none">ยกเลิกโดย {{ p.voided_by }} {{ p.voided_at }}{% if p.void_note %} ({{ p.void_note }}){% endif %}</span>
      {% else %}<form method="POST" action="{{ action }}" class="m-0" onsubmit="var r=prompt('ยกเลิกรายการ #{{ p.id }} — ระบุเหตุผล (ไม่บังคับ)');if(r===null)return false;this.reason.value=r;return true;">
        {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
        <input type="hidden" name="op" value="void"><input type="hidden" name="pay_id" value="{{ p.id }}"><input type="hidden" name="reason" value="">{% if not show_name %}<input type="hidden" name="cp" value="{{ p.key }}">{% endif %}
        <button class="btn btn-link btn-sm text-danger p-0">ยกเลิก</button></form>{% endif %}</td></tr>
  {% else %}<tr><td colspan="11" class="text-muted">ยังไม่มีรายการ</td></tr>{% endfor %}</tbody></table></div>
{% endmacro %}
"""


def _acct_totals(rows):
    t = {"amount": 0.0, "disc": 0.0, "net": 0.0, "payout": 0.0, "profit": 0.0, "paid": 0.0, "due": 0.0, "recv": 0.0, "pay": 0.0, "n_recv": 0, "n_pay": 0}
    for r in rows:
        for k in ("amount", "disc", "net", "payout", "profit", "paid", "due"):
            t[k] += r[k]
        if r["due"] > 0.004:
            t["recv"] += r["due"]; t["n_recv"] += 1
        elif r["due"] < -0.004:
            t["pay"] += -r["due"]; t["n_pay"] += 1
    return t


def _acct_filter(sell, flt):
    """กรองรายชื่อ/งวด  ถ้ากรองหวย/งวด จะรวมยอดใหม่เฉพาะงวดที่เลือก"""
    out = []
    q = (flt.get("q") or "").strip().casefold()
    for r in sell:
        if q and q not in r["name"].casefold():
            continue
        if flt.get("kind") and r["kind"] != flt["kind"]:
            continue
        if flt.get("lt") or flt.get("df"):
            ds = [d for d in r["draws"] if (not flt.get("lt") or d["lotto"] == flt["lt"]) and (not flt.get("df") or d["draw"] == flt["df"])]
            if not ds:
                continue
            r = dict(r, draws=ds, pending=sum(1 for d in ds if not d["has_result"]),
                     **{k: sum(d[k] for d in ds) for k in ("amount", "disc", "net", "payout", "profit", "paid", "due")})
        st = flt.get("st")
        if st == "recv" and not r["due"] > 0.004: continue
        if st == "pay" and not r["due"] < -0.004: continue
        if st == "due" and abs(r["due"]) <= 0.004: continue
        if st == "clear" and (abs(r["due"]) > 0.004 or r["pending"]): continue
        if st == "pending" and not r["pending"]: continue
        out.append(r)
    return out


def render_accounts(c, me, page, action, hidden, cp=None, qs="", flt=None, export_url=None):
    """หน้าบัญชี/เคลียร์ยอด  page='/accounts'  qs='&user=..&draw=..' (ใช้ต่อท้ายลิงก์)  flt=ตัวกรองจาก query string  คืน HTML"""
    flt = {k: str((flt or {}).get(k, "") or "") for k in ("q", "kind", "st", "lt", "df")}
    data = account_summary(c, me)
    detail = None
    if cp:
        detail = next((r for r in data["sell"] if r["key"] == cp), None)
    lottos = draws_opt = []
    pays = []
    bills, truncated = {}, False
    if detail:
        detail = dict(detail, draw_due_sum=sum(d["due"] for d in detail["draws"]))
        lottos = [[l, l or "(ไม่ระบุ)"] for l in dict.fromkeys(d["lotto"] for d in detail["draws"])]
        draws_opt = [[f"{d['lotto']}||{d['draw']}", f"{d['lotto']} งวด {d['draw']}"] for d in detail["draws"]]
        k_bt, _, k_id = cp.partition(":")
        pays = [p for p in _all_payments(c, me, 1000) if p["key"] == cp][:200]
        results, half = _draw_lookups(c)
        bills, truncated = account_bills(c, me, k_bt, _to_id(k_id), results, half)
        rows, tot, audit = [], {}, {}
        all_lottos = all_draws = []
    else:
        pays = _all_payments(c, me, 300)
        all_lottos = list(dict.fromkeys(d["lotto"] for r in data["sell"] for d in r["draws"]))
        all_draws = list(dict.fromkeys(d["draw"] for r in data["sell"] for d in r["draws"]))
        rows = _acct_filter(data["sell"], flt)
        tot = _acct_totals(rows)
        audit = account_audit(c, me, data)
    tpl = _ACCT_MACROS + _ACCT_HTML
    return _Jinja(tpl, autoescape=True).render(
        page=page, action=action, hidden=hidden, qs=qs, qs0=("?" + qs[1:]) if qs else "", sell=rows, buy=data["buy"], tot=tot,
        detail=detail, lottos=lottos, draws_opt=draws_opt, pays=pays, bills=bills, bills_truncated=truncated, audit=audit,
        flt=flt, flt_on=any(flt.values()), all_lottos=all_lottos, all_draws=all_draws,
        export_url=export_url or (page + "/export" + (("?" + qs[1:]) if qs else "")), me_name=me["username"],
        now=get_thai_time().strftime("%d/%m/%Y %H:%M"))


# ============================================================ สำรอง / ส่งออก / นำเข้าฐานข้อมูล (แอดมินเท่านั้น)

import csv
import io
import zipfile
from decimal import Decimal

_TBL_RE = re.compile(r"^[a-z0-9_]+$")
_DEL_FIRST = ["transactions", "cancelledtransactions", "tempdraft", "blockednumbers", "customerlottorates", "agentsettlements",
              "payments", "creditledger", "channellinks", "drawresults", "customers", "lotterycampaigns"]
_INS_FIRST = ["users", "lotterycampaigns", "customers"]


def backup_tables(c):
    """[(ชื่อตาราง, จำนวนแถว)] ของทุกตารางใน schema public"""
    c.execute("SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE' ORDER BY table_name")
    out = []
    for (t,) in c.fetchall():
        if not _TBL_RE.match(t):
            continue
        c.execute(f'SELECT COUNT(*) FROM "{t}"')
        out.append((t, c.fetchone()[0]))
    return out


def _cell(v):
    if v is None:
        return None
    if isinstance(v, Decimal):
        return float(v)
    if isinstance(v, (datetime,)) or hasattr(v, "isoformat"):
        return v.isoformat(sep=" ") if isinstance(v, datetime) else v.isoformat()
    if isinstance(v, (bytes, bytearray, memoryview)):
        return bytes(v).hex()
    return v


def _dump_table(c, t):
    c.execute(f'SELECT * FROM "{t}"')
    cols = [d[0] for d in c.description]
    return cols, [[_cell(v) for v in r] for r in c.fetchall()]


def _pick(c, tables):
    allt = [t for t, _n in backup_tables(c)]
    return [t for t in allt if not tables or t in tables]


def export_xlsx(c, tables=None):
    from openpyxl import Workbook
    from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
    wb = Workbook(write_only=True)
    meta = wb.create_sheet("_meta")
    meta.append(["build", BUILD])
    meta.append(["exported_at", get_thai_time().strftime("%Y-%m-%d %H:%M:%S")])
    for t in _pick(c, tables):
        cols, rows = _dump_table(c, t)
        ws = wb.create_sheet(t[:31])
        ws.append(cols)
        for r in rows:
            ws.append([ILLEGAL_CHARACTERS_RE.sub("", v)[:32000] if isinstance(v, str) else v for v in r])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def export_zip_csv(c, tables=None):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for t in _pick(c, tables):
            cols, rows = _dump_table(c, t)
            s = io.StringIO()
            w = csv.writer(s)
            w.writerow(cols)
            w.writerows(rows)
            z.writestr(t + ".csv", "﻿" + s.getvalue())
    return buf.getvalue()


def export_json(c, tables=None):
    out = {"_meta": {"build": BUILD, "exported_at": get_thai_time().strftime("%Y-%m-%d %H:%M:%S")}, "tables": {}}
    for t in _pick(c, tables):
        cols, rows = _dump_table(c, t)
        out["tables"][t] = {"columns": cols, "rows": rows}
    return json.dumps(out, ensure_ascii=False).encode("utf-8")


def parse_backup_file(name, data):
    """อ่านไฟล์สำรอง (.json / .zip ของ csv / .xlsx) -> {ตาราง: (คอลัมน์, แถว)}"""
    low = (name or "").lower()
    out = {}
    if low.endswith(".json"):
        obj = json.loads(data.decode("utf-8-sig"))
        for t, v in (obj.get("tables") or {}).items():
            out[t.lower()] = (v["columns"], v["rows"])
    elif low.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for n in z.namelist():
                if n.lower().endswith(".csv"):
                    rows = list(csv.reader(io.StringIO(z.read(n).decode("utf-8-sig"))))
                    if rows:
                        out[os.path.basename(n)[:-4].lower()] = (rows[0], rows[1:])
    elif low.endswith(".xlsx"):
        from openpyxl import load_workbook
        wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
        for ws in wb.worksheets:
            if ws.title.startswith("_"):
                continue
            rows = [list(r) for r in ws.iter_rows(values_only=True)]
            if rows:
                out[ws.title.lower()] = ([str(x) for x in rows[0]], rows[1:])
    else:
        raise ValueError("รองรับเฉพาะไฟล์ .xlsx / .zip (CSV) / .json ที่ส่งออกจากระบบนี้")
    return out


def import_backup(c, me, parsed, mode="merge"):
    """นำเข้าข้อมูล  mode='merge' (เพิ่มเฉพาะแถวที่ id ยังไม่มี) | 'replace' (ล้างตารางนั้นแล้วใส่ตามไฟล์)
    ทำทั้งหมดในธุรกรรมเดียว (ผิดพลาด = ย้อนกลับทั้งหมด)  คืน (ok, ข้อความ, รายงาน[])"""
    if me["role"] != "Admin":
        return False, "เฉพาะแอดมิน", []
    existing = {t for t, _n in backup_tables(c)}
    use = [t for t in parsed if t in existing]
    skipped = [t for t in parsed if t not in existing]
    if not use:
        return False, "ไม่พบตารางที่ตรงกับระบบในไฟล์", []
    if mode == "replace" and "users" in use:
        cols, rows = parsed["users"]
        try:
            ui = [x.lower() for x in cols].index("username")
        except ValueError:
            return False, "ตาราง users ในไฟล์ไม่มีคอลัมน์ username", []
        if me["username"] not in [str(r[ui]) for r in rows if len(r) > ui]:
            return False, "โหมดแทนที่: ไฟล์สำรองไม่มีบัญชีแอดมินที่คุณใช้อยู่ ระบบยกเลิกเพื่อกันล็อกตัวเองออก", []
    report = []
    if mode == "replace":
        order = [t for t in _DEL_FIRST if t in use] + [t for t in use if t not in _DEL_FIRST and t != "users"] + (["users"] if "users" in use else [])
        for t in order:
            c.execute(f'DELETE FROM "{t}"')
    ins = [t for t in _INS_FIRST if t in use] + [t for t in use if t not in _INS_FIRST]
    for t in ins:
        cols, rows = parsed[t]
        c.execute("SELECT column_name, data_type FROM information_schema.columns WHERE table_schema='public' AND table_name=%s", (t,))
        types = {r[0].lower(): r[1] for r in c.fetchall()}
        idx = [(i, str(cn).lower()) for i, cn in enumerate(cols) if str(cn).lower() in types]
        if not idx:
            skipped.append(t)
            continue
        names = ", ".join(f'"{n}"' for _i, n in idx)
        ph = ", ".join(["%s"] * len(idx))
        sql = f'INSERT INTO "{t}" ({names}) VALUES ({ph}) ON CONFLICT DO NOTHING'
        n_ok = 0
        for r in rows:
            vals = []
            for i, n in idx:
                v = r[i] if i < len(r) else None
                if v == "" and types[n] not in ("text", "character varying", "character"):
                    v = None
                vals.append(v)
            if all(v is None for v in vals):
                continue
            c.execute(sql, vals)
            n_ok += max(c.rowcount, 0) if isinstance(getattr(c, "rowcount", 0), int) else 1
        if "id" in types:
            c.execute(f"SELECT setval(pg_get_serial_sequence('{t}', 'id'), COALESCE((SELECT MAX(id) FROM \"{t}\"), 1))")
        report.append((t, len(rows), n_ok))
    msg = f"นำเข้าแล้ว {len(report)} ตาราง ({'แทนที่' if mode == 'replace' else 'รวมข้อมูล'})"
    if skipped:
        msg += " · ข้ามตารางที่ไม่รู้จัก: " + ", ".join(skipped[:8])
    return True, msg, report


_BACKUP_HTML = """
<div class="container my-3" style="max-width:1000px">
  <h3 class="fw-bold text-primary">💾 สำรอง / ส่งออก / นำเข้าข้อมูล</h3>
  <div class="alert alert-warning small">ไฟล์สำรองมีข้อมูลสำคัญทั้งหมดของระบบ (รวมบัญชีผู้ใช้และรหัสผ่านที่เข้ารหัส) — เก็บไว้ในที่ปลอดภัย และแนะนำให้ดาวน์โหลดสำรองก่อนนำเข้า/แทนที่ข้อมูลทุกครั้ง</div>
  <form method="GET" action="{{ dl_action }}" class="card shadow-sm p-3 mb-4">
    {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
    <h5 class="fw-bold">⬇️ ส่งออก (ดาวน์โหลด)</h5>
    <div class="small mb-2"><label><input type="checkbox" id="allT" checked onchange="document.querySelectorAll('.tb').forEach(x=>x.checked=this.checked)"> เลือกทั้งหมด</label></div>
    <div class="row row-cols-2 row-cols-md-3 g-1 mb-3">
      {% for t, n in tables %}<div class="col"><label class="small"><input type="checkbox" class="tb" name="t" value="{{ t }}" checked> {{ t }} <span class="text-muted">({{ "{:,}".format(n) }})</span></label></div>{% endfor %}
    </div>
    <div class="d-flex flex-wrap gap-2">
      <button name="fmt" value="xlsx" class="btn btn-success fw-bold">📗 Excel (.xlsx)</button>
      <button name="fmt" value="zip" class="btn btn-outline-success fw-bold">🗜️ CSV (.zip)</button>
      <button name="fmt" value="json" class="btn btn-outline-secondary fw-bold">{ } JSON</button>
    </div>
  </form>
  <form method="POST" action="{{ im_action }}" enctype="multipart/form-data" class="card shadow-sm p-3 border-danger">
    {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
    <h5 class="fw-bold text-danger">⬆️ นำเข้า (กู้คืน)</h5>
    <div class="mb-2"><input type="file" name="file" accept=".xlsx,.zip,.json" class="form-control" required>
      <div class="form-text">รองรับไฟล์ที่ส่งออกจากหน้านี้ (.xlsx / .zip / .json) · สูงสุด 40MB</div></div>
    <div class="mb-2">
      <label class="me-3"><input type="radio" name="mode" value="merge" checked> รวมข้อมูล (เพิ่มเฉพาะแถวที่ id ยังไม่มี — ปลอดภัย)</label><br>
      <label><input type="radio" name="mode" value="replace"> แทนที่ (ล้างตารางที่อยู่ในไฟล์ แล้วใส่ตามไฟล์ — อันตราย)</label>
    </div>
    <div class="mb-2"><input type="text" name="confirm" class="form-control" placeholder='พิมพ์คำว่า "ยืนยัน" เพื่อนำเข้า' autocomplete="off" required></div>
    <button class="btn btn-danger fw-bold" onclick="return confirm('ยืนยันนำเข้าข้อมูล? (ดาวน์โหลดสำรองไว้แล้วใช่ไหม)')">นำเข้าข้อมูล</button>
  </form>
</div>
"""


def render_backup(c, me, dl_action, im_action, hidden):
    if me["role"] != "Admin":
        return '<div class="container my-4"><div class="alert alert-danger">เมนูนี้สำหรับแอดมินเท่านั้น</div></div>'
    return _Jinja(_BACKUP_HTML, autoescape=True).render(tables=backup_tables(c), dl_action=dl_action, im_action=im_action, hidden=hidden)


def backup_download(c, me, fmt, tables):
    """คืน (bytes, ชื่อไฟล์, mime) หรือ None ถ้าไม่ใช่แอดมิน"""
    if me["role"] != "Admin":
        return None
    tables = [t for t in (tables or []) if _TBL_RE.match(t)]
    stamp = get_thai_time().strftime("%Y%m%d-%H%M")
    if fmt == "zip":
        return export_zip_csv(c, tables), f"lotto-backup-{stamp}.zip", "application/zip"
    if fmt == "json":
        return export_json(c, tables), f"lotto-backup-{stamp}.json", "application/json"
    return export_xlsx(c, tables), f"lotto-backup-{stamp}.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


# ============================================================ ระบบเจ้ามือรายย่อย (ตั้งเพดานรับ / วิเคราะห์กำไร-ขาดทุน / ตัดส่งเจ้า)
# หลักการ (แบบ ก): โพยของลูกค้าเจ้ามือเข้าบัญชีเจ้ามือตามปกติ (Transactions username=เจ้ามือ)
# ส่วนที่เกินเพดาน "ตีออก" = สร้างบิลซื้อของเจ้ามือกับ upline/บริษัท (Transactions customer_type='User') บันทึกไว้ใน DealerForwards
# เจ้ามือได้ผลตอบแทนเป็นส่วนลดตามเรตที่ upline ตั้งให้  กำไร/ขาดทุนระหว่างกันเห็นได้ในเมนูบัญชีตามปกติ

import itertools

_D_TYPES = ("3ตัวตรง", "3ตัวโต๊ด", "2ตัวบน", "2ตัวล่าง", "วิ่งบน", "วิ่งล่าง")
_D_RATE_KEY = {"3ตัวตรง": "pay_3d", "3ตัวโต๊ด": "pay_3tod", "2ตัวบน": "pay_2d", "2ตัวล่าง": "pay_2d", "วิ่งบน": "pay_run_top", "วิ่งล่าง": "pay_run_bot"}
_D_KIND = {"3ตัวตรง": "3d", "3ตัวโต๊ด": "3d", "2ตัวบน": "2d", "2ตัวล่าง": "2d", "วิ่งบน": "run", "วิ่งล่าง": "run"}


def is_dealer(c, user_id):
    c.execute("SELECT COALESCE(dealer_enabled, FALSE) FROM Users WHERE id=%s", (user_id,))
    r = c.fetchone()
    return bool(r and r[0])


def dealer_upline(c, dealer):
    """ผู้ขายฝั่งบริษัทที่เจ้ามือซื้อด้วย = upline โดยตรง ถ้าไม่มีใช้แอดมินคนแรก"""
    if dealer.get("parent_user"):
        u = get_user(c, dealer["parent_user"])
        if u:
            return u
    c.execute("SELECT username FROM Users WHERE LOWER(role)='admin' ORDER BY id LIMIT 1")
    r = c.fetchone()
    return get_user(c, r[0]) if r else None


def _d_campaign(c, q_c):
    opts = risk_options(c)
    f = q_c if (q_c or "").startswith("c:") else (opts[0]["value"] if opts else "")
    camp = get_campaign(c, int(f[2:])) if f.startswith("c:") and f[2:].isdigit() else None
    return camp, f, opts


def _d_default_plan():
    return {"keep": 100.0, "budget": None, "caps": {}, "over": {}, "pcts": {}, "cap_min": 50.0, "cap_step": 10.0}


def dealer_plan_load(c, dealer, camp):  # plan: keep, budget, caps, over, pcts
    c.execute("SELECT plan FROM DealerPlans WHERE dealer=%s AND lotto_name=%s AND draw_date=%s", (dealer["username"], camp["lotto_name"], camp["draw_date"]))
    r = c.fetchone()
    p = _d_default_plan()
    if r and r[0]:
        try:
            p.update(json.loads(r[0]))
        except ValueError:
            pass
    return p


def dealer_plan_save(c, dealer, camp, plan):
    js = json.dumps(plan, ensure_ascii=False)
    now = get_thai_time().strftime("%Y-%m-%d %H:%M:%S")
    c.execute("UPDATE DealerPlans SET plan=%s, updated_at=%s WHERE dealer=%s AND lotto_name=%s AND draw_date=%s",
              (js, now, dealer["username"], camp["lotto_name"], camp["draw_date"]))
    if not c.rowcount:
        c.execute("INSERT INTO DealerPlans (dealer, lotto_name, draw_date, plan, updated_at) VALUES (%s,%s,%s,%s,%s)",
                  (dealer["username"], camp["lotto_name"], camp["draw_date"], js, now))


def dealer_state(c, dealer, camp, f):
    """ยอดขายของลูกค้าเจ้ามือ (sold) + ยอดที่ตีออกไปแล้ว (fwd) แยกตาม (เลข, ประเภท)"""
    where, wargs = _sales_filter(c, f)
    c.execute("SELECT num, type, COALESCE(SUM(amount),0), COALESCE(SUM(amount*payout_rate),0), COALESCE(SUM(net),0) FROM Transactions "
              "WHERE username=%s AND COALESCE(customer_type,'Customer')='Customer'" + where + " GROUP BY num, type", (dealer["username"], *wargs))
    sold = {(str(n).strip(), str(t).strip()): {"amt": float(a), "pay": float(p), "net": float(nt)} for n, t, a, p, nt in c.fetchall()}
    c.execute("SELECT num, type, COALESCE(SUM(amount),0), COALESCE(SUM(amount*payout_rate),0), COALESCE(SUM(net),0) FROM Transactions "
              "WHERE bill_no IN (SELECT bill_no FROM DealerForwards WHERE dealer=%s)" + where + " GROUP BY num, type", (dealer["username"], *wargs))
    fwd = {(str(n).strip(), str(t).strip()): {"amt": float(a), "pay": float(p), "net": float(nt)} for n, t, a, p, nt in c.fetchall()}
    rates, _src = get_rates(c, f"user_{dealer['id']}", camp["lotto_name"])
    rates = rates or dict(RATE_DEFAULTS)
    bm = get_blocked_map_for(c, dealer["username"], camp["lotto_name"], camp["draw_date"])
    return {"sold": sold, "fwd": fwd, "rates": rates, "half": {n for n, s in bm.items() if s == "จ่ายครึ่ง"},
            "closed": {n for n, s in bm.items() if s == "ปิดรับ"}}


def dealer_compute(st, plan):
    """คำนวณต่อรายการ: เก็บเอง / ตีออก / ยอดจ่ายถ้าถูกสุทธิ  แล้วสรุปกำไร-ขาดทุนต่อเลขบน/ล่าง"""
    keep = max(0.0, min(100.0, float(plan.get("keep") or 100))) / 100.0
    rates, half, closed = st["rates"], st["half"], st["closed"]
    items = {}
    for key in set(st["sold"]) | set(st["fwd"]):
        n, t = key
        S = st["sold"].get(key, {}).get("amt", 0.0)
        cust_pay = st["sold"].get(key, {}).get("pay", 0.0)
        net = st["sold"].get(key, {}).get("net", 0.0)
        F0 = st["fwd"].get(key, {}).get("amt", 0.0)
        fp0 = st["fwd"].get(key, {}).get("pay", 0.0)
        fn0 = st["fwd"].get(key, {}).get("net", 0.0)
        cap = plan.get("over", {}).get(f"{n}|{t}", plan.get("caps", {}).get(t))
        kept_t = S * keep if cap in (None, "") else min(S * keep, float(cap))
        is_closed = n in closed
        send = 0.0 if is_closed else max(0.0, round(S - kept_t - F0, 2))
        rco = rates[_D_RATE_KEY[t]]
        hf = 0.5 if n in half else 1.0
        fwd_amt = F0 + send
        fwd_pay = (fp0 + send * rco) * hf
        fwd_net = fn0 + send * (1 - disc_pct(rates, _D_KIND[t]) / 100.0)
        items[key] = {"num": n, "type": t, "amt": S, "net": net, "kept": max(S - fwd_amt, 0.0), "fwd": fwd_amt, "send": send,
                      "cust_pay": cust_pay * hf, "fwd_pay": fwd_pay, "exp": cust_pay * hf - fwd_pay, "fwd_net": fwd_net, "closed": is_closed}
    net_cust = sum(v["net"] for v in items.values())
    fwd_net = sum(v["fwd_net"] for v in items.values())
    base = net_cust - fwd_net

    def mp(field):
        m = {t: {} for t in _D_TYPES}
        for (n, t), v in items.items():
            m[t][n] = m[t].get(n, 0.0) + v[field]
        return m
    M = {k: mp(k) for k in ("amt", "kept", "fwd", "exp")}
    tod_tot = {fld: {} for fld in M}
    for fld in M:
        for n, v in M[fld]["3ตัวโต๊ด"].items():
            k = "".join(sorted(n))
            tod_tot[fld][k] = tod_tot[fld].get(k, 0.0) + v

    def top_sum(fld, r):
        m = M[fld]
        k = "".join(sorted(r))
        return (m["3ตัวตรง"].get(r, 0.0) + tod_tot[fld].get(k, 0.0) - m["3ตัวโต๊ด"].get(r, 0.0) + m["2ตัวบน"].get(r[-2:], 0.0)
                + sum(m["วิ่งบน"].get(d, 0.0) for d in set(r)))

    def bot_sum(fld, r):
        m = M[fld]
        return m["2ตัวล่าง"].get(r, 0.0) + sum(m["วิ่งล่าง"].get(d, 0.0) for d in set(r))
    tops, bots = [], []
    for i in range(1000):
        r = f"{i:03d}"
        a = top_sum("amt", r)
        if a > 0 or top_sum("fwd", r) > 0:
            e = top_sum("exp", r)
            tops.append({"num": r, "amt": a, "kept": top_sum("kept", r), "fwd": top_sum("fwd", r), "exp": e, "profit": base - e})
    for i in range(100):
        r = f"{i:02d}"
        a = bot_sum("amt", r)
        if a > 0 or bot_sum("fwd", r) > 0:
            e = bot_sum("exp", r)
            bots.append({"num": r, "amt": a, "kept": bot_sum("kept", r), "fwd": bot_sum("fwd", r), "exp": e, "profit": base - e})
    wt, wb = max((x["exp"] for x in tops), default=0.0), max((x["exp"] for x in bots), default=0.0)
    wt, wb = max(wt, 0.0), max(wb, 0.0)
    tot = {"sales": sum(v["amt"] for v in items.values()), "net_cust": net_cust, "kept": sum(v["kept"] for v in items.values()),
           "fwd": sum(v["fwd"] for v in items.values()), "send": sum(v["send"] for v in items.values()),
           "fwd_net": fwd_net, "base": base, "worst_top": wt, "worst_bot": wb, "worst_profit": base - wt - wb,
           "fwd_disc": sum(v["fwd"] for v in items.values()) - fwd_net}
    return {"items": items, "tops": tops, "bots": bots, "tot": tot}


def dealer_auto(st, keep_pct, budget):
    """ตั้งเพดานอัตโนมัติ: จ่ายสุทธิ (ส่วนที่เจ้ามือแบกเอง) ต่อ 'เลขที่ออก' ไม่เกิน budget  คืน {"เลข|ประเภท": เพดานรับ}"""
    keep = max(0.0, min(100.0, float(keep_pct or 100))) / 100.0
    rates, half, closed = st["rates"], st["half"], st["closed"]
    k, c0, w, locked = {}, {}, {}, set()
    for key, v in st["sold"].items():
        n, t = key
        S, F0 = v["amt"], st["fwd"].get(key, {}).get("amt", 0.0)
        fp0 = st["fwd"].get(key, {}).get("pay", 0.0)
        hf = 0.5 if n in half else 1.0
        rco = rates[_D_RATE_KEY[t]]
        k[key] = max(S - F0, 0.0) if n in closed else min(S * keep, max(S - F0, 0.0))
        if n in closed:
            locked.add(key)
        c0[key] = (v["pay"] - fp0 - (S - F0) * rco) * hf
        w[key] = rco * hf

    def contrib_top(r):
        ks = [(r, "3ตัวตรง"), (r[-2:], "2ตัวบน")] + [(p, "3ตัวโต๊ด") for p in {"".join(x) for x in itertools.permutations(r)} if p != r] + [(d, "วิ่งบน") for d in set(r)]
        return [x for x in ks if x in k]

    def contrib_bot(r):
        return [x for x in [(r, "2ตัวล่าง")] + [(d, "วิ่งล่าง") for d in set(r)] if x in k]
    groups = [g for g in [contrib_top(f"{i:03d}") for i in range(1000)] + [contrib_bot(f"{i:02d}") for i in range(100)] if g]
    L = float(budget)
    for _ in range(80):
        changed = False
        for g in groups:
            E = sum(c0[x] + k[x] * w[x] for x in g)
            if E <= L + 1e-6:
                continue
            adj = [x for x in g if x not in locked and k[x] > 0]
            if not adj:
                continue
            fixed = sum(c0[x] + k[x] * w[x] for x in g if x not in adj)
            allowed = L - fixed
            cur = sum(k[x] * w[x] for x in adj)
            f = max(allowed / cur, 0.0) if cur > 0 else 0.0
            f = min(f, 1.0)
            if allowed <= 0:
                f = 0.0
            for x in adj:
                k[x] = max(k[x] * f - 0.005, 0.0) if f < 1.0 else k[x]
            changed = True
        if not changed:
            break
    out = {}
    for key, v in st["sold"].items():
        if key in locked:
            continue
        if k[key] < v["amt"] * keep - 0.005:
            out[f"{key[0]}|{key[1]}"] = round(k[key], 2)
    return out


def dealer_avg_rate(st, t):
    """อัตราจ่ายเฉลี่ยถ่วงน้ำหนักของ 'ลูกค้าจริง' ในหมวด (ยอดจ่ายรวม ÷ ยอดซื้อรวม) — ไม่มียอดใช้อัตราของบัญชีเจ้ามือ"""
    amt = sum(v["amt"] for (n, tt), v in st["sold"].items() if tt == t)
    pay = sum(v["pay"] for (n, tt), v in st["sold"].items() if tt == t)
    if amt > 0 and pay > 0:
        return pay / amt
    return float(st["rates"][_D_RATE_KEY[t]] or 0)


def dealer_safe_limit(st, t, pct):
    """สูตร P+: ยอดรับสู้สูงสุดต่อเลข = (ยอดรับสุทธิรวมทั้งหมวด หลังหักส่วนลด × % ที่ยอมสู้) ÷ อัตราจ่ายเฉลี่ยของลูกค้า"""
    net_t = sum(v["net"] for (n, tt), v in st["sold"].items() if tt == t)
    rate = dealer_avg_rate(st, t)
    return (net_t * float(pct) / 100.0 / rate) if rate > 0 else 0.0


def dealer_pct_cap(st, t, pct, cmin=50.0, cstep=10.0):
    """เพดานจากสูตร % แล้ว: ปัดลงเป็นขั้น cstep และไม่ต่ำกว่าเพดานขั้นต่ำ cmin"""
    lim = dealer_safe_limit(st, t, pct)
    if cstep and cstep > 0:
        lim = math.floor(lim / cstep) * cstep
    return round(max(lim, float(cmin or 0)), 2)


def dealer_caps_from(st, get):
    """อ่านเพดานต่อประเภทจากฟอร์ม/query: pct_<ประเภท> (แบบ Auto %) มาก่อน cap_<ประเภท> (แบบเลื่อนสไลด์)
    cap_min/cap_step = เพดานขั้นต่ำต่อเลข / ขั้นปัดลง (ใช้กับเพดานที่มาจาก %)  คืน (caps, pcts, cmin, cstep)"""
    cmin = _f(get("cap_min"), 50.0)
    cstep = _f(get("cap_step"), 10.0)
    cmin, cstep = max(cmin, 0.0), max(cstep, 0.0)
    caps, pcts = {}, {}
    for t in _D_TYPES:
        pct = _f(get("pct_" + t))
        if pct:
            pct = min(pct, 100.0)
            caps[t], pcts[t] = dealer_pct_cap(st, t, pct, cmin, cstep), pct
        else:
            v = _f(get("cap_" + t))
            if v is not None:
                caps[t] = v
    return caps, pcts, cmin, cstep


def dealer_spread(st, keep_pct, target_send):
    """สูตรกระจายเลข: ต้องการ 'ยอดส่งออกรวม' = target_send  ระบบหาเพดานจ่ายต่อเลข (ยอดสู้) ที่ทำให้ยอดส่งรวมใกล้เป้าที่สุด
    โดยลดเลขที่เสี่ยงสุดก่อน (ตัดยอดสูงสุดลงมาเสมอกัน) แทนการตีออกเท่ากันทุกเลข  คืน (over, budget, ยอดส่งจริง)"""
    keep = max(0.0, min(100.0, float(keep_pct or 100)))
    base_plan = {"keep": keep, "caps": {}, "over": {}}
    base = dealer_compute(st, base_plan)["tot"]["send"]
    target = float(target_send or 0)
    if target <= base + 0.5:
        return {}, 0.0, base
    hi = max(1.0, sum(v["amt"] for v in st["sold"].values()) * 600.0)
    lo = 0.0
    best = (dealer_auto(st, keep, 0.0001), 0.0001)
    for _ in range(22):
        mid = (lo + hi) / 2
        over = dealer_auto(st, keep, mid)
        sent = dealer_compute(st, {"keep": keep, "caps": {}, "over": over})["tot"]["send"]
        if sent >= target:
            best, lo = (over, mid), mid
        else:
            hi = mid
    over, b = best
    return over, b, dealer_compute(st, {"keep": keep, "caps": {}, "over": over})["tot"]["send"]


def _f(v, default=None):
    try:
        x = float(str(v).replace(",", "").strip())
        return x if x >= 0 else default
    except (TypeError, ValueError):
        return default


def dealer_can_view(c, me, dname):
    d = get_user(c, dname)
    if not d:
        return None
    if me["username"] == d["username"] or me["role"] == "Admin" or d["username"] in get_subtree(c, me["username"]):
        return d
    return None


def dealer_enable(c, me, form):
    if me["role"] != "Admin":
        return False, "เฉพาะแอดมินกำหนดสิทธิ์เจ้ามือรายย่อย"
    u = get_user(c, str(form.get("username", "")))
    if not u or u["role"] == "Admin":
        return False, "ไม่พบผู้ใช้"
    on = str(form.get("on", "")) == "1"
    c.execute("UPDATE Users SET dealer_enabled=%s WHERE id=%s", (on, u["id"]))
    return True, f"{'เปิด' if on else 'ปิด'}สิทธิ์เจ้ามือรายย่อยของ {u['username']} แล้ว"


def dealer_plan_apply(c, me, form):
    """บันทึกแผน: op=caps (สัดส่วน/เพดานต่อประเภท) | auto (คำนวณอั้นอัตโนมัติจากยอดสู้) | clear"""
    if not is_dealer(c, me["id"]):
        return False, "บัญชีนี้ไม่มีสิทธิ์เจ้ามือรายย่อย"
    camp, f, _o = _d_campaign(c, str(form.get("c", "")))
    if not camp:
        return False, "ไม่พบงวด"
    op = str(form.get("op", "caps"))
    plan = dealer_plan_load(c, me, camp)
    if op == "clear":
        plan = _d_default_plan()
        dealer_plan_save(c, me, camp, plan)
        return True, "ล้างแผนของงวดนี้แล้ว (ถือสู้ 100% ไม่ตีออก)"
    keep = _f(form.get("keep"), 100.0)
    plan["keep"] = min(max(keep, 0.0), 100.0)
    plan["caps"], plan["pcts"], plan["cap_min"], plan["cap_step"] = dealer_caps_from(dealer_state(c, me, camp, f), form.get)
    budget = _f(form.get("budget"))
    plan["budget"] = budget
    if op == "spread":
        tgt = _f(form.get("target_send"))
        if not tgt:
            return False, "กรุณาใส่ยอดที่ต้องการส่งออกรวม (บาท)"
        st = dealer_state(c, me, camp, f)
        over, b, got = dealer_spread(st, plan["keep"], tgt)
        plan["over"], plan["budget"] = over, (round(b, 2) if b else None)
        msg = f"กระจายเลขแล้ว: เป้าส่งออก {tgt:,.0f} → ได้ {got:,.2f} (เพดานจ่ายต่อเลข ≈ {b:,.0f} · ปรับ {len(over)} รายการ)"
    elif op == "auto":
        if not budget:
            return False, "กรุณาใส่ยอดสู้ (จ่ายสูงสุดต่อเลข) ก่อนกด ใช้ค่านี้"
        st = dealer_state(c, me, camp, f)
        plan["over"] = dealer_auto(st, plan["keep"], budget)
        worst = dealer_compute(st, plan)["tot"]["worst_profit"]
        msg = (f"ตั้งเพดานทุกหมวดจากงบรวมแล้ว: ปรับ {len(plan['over'])} รายการ (ยอดสู้ {budget:,.0f} · ถือสู้ {plan['keep']:g}%) · "
               f"กำไร/ขาดทุนเลวร้ายสุดตามแผนนี้ {worst:,.0f} บาท")
    else:
        plan["over"] = {}
        msg = f"บันทึกสัดส่วนถือสู้ {plan['keep']:g}% และเพดานต่อประเภทแล้ว"
    dealer_plan_save(c, me, camp, plan)
    return True, msg


def dealer_forward(c, me, form):
    """สั่งตัดส่งเจ้า: สร้างบิลซื้อของเจ้ามือกับ upline เฉพาะส่วนที่เกินเพดาน (ทำได้ซ้ำ ระบบส่งเฉพาะส่วนต่างที่ยังไม่ได้ส่ง)"""
    if not is_dealer(c, me["id"]):
        return False, "บัญชีนี้ไม่มีสิทธิ์เจ้ามือรายย่อย"
    camp, f, _o = _d_campaign(c, str(form.get("c", "")))
    if not camp:
        return False, "ไม่พบงวด"
    ok, reason = campaign_open(camp)
    if not ok:
        return False, reason + " ไม่สามารถตัดส่งเจ้าได้"
    seller = dealer_upline(c, me)
    if not seller:
        return False, "ไม่พบ upline/บริษัทสำหรับส่งยอด"
    c.execute("SELECT 1 FROM Users WHERE id=%s FOR UPDATE", (me["id"],))          # กันกดซ้ำพร้อมกัน
    st = dealer_state(c, me, camp, f)
    comp = dealer_compute(st, dealer_plan_load(c, me, camp))
    entries = {}
    for (n, t), v in comp["items"].items():
        if v["send"] > 0:
            e = entries.setdefault(n, [n, 0.0, 0.0])
            e[1 if t in TOP_TYPES else 2] += v["send"]
    if not entries:
        return False, "ไม่มียอดเกินเพดานที่ต้องส่ง (หรือส่งครบแล้ว)"
    blocked = get_blocked_map(c, camp["lotto_name"], camp["draw_date"])
    rows, rejected, invalid = make_draft_rows(st["rates"], blocked, [tuple(e) for e in entries.values()], seller["username"], "User", me["id"], camp, 10 ** 9)
    if not rows:
        return False, "ไม่มีรายการที่ส่งได้"
    bill_no = generate_bill_no(c, camp["lotto_name"], camp["draw_date"], "User", me["id"])
    total_net = sum(r[8] for r in rows)
    acct = credit_account(c, "User", me["id"], seller)
    if acct:
        ok_c, why = credit_charge(c, acct, total_net, bill_no, me["username"])
        if not ok_c:
            return False, why
    ts = get_thai_time().strftime("%d/%m/%Y %H:%M:%S")
    c.executemany("INSERT INTO Transactions (draw_date, timestamp, username, customer_id, customer_name, customer_type, bill_no, num, type, amount, "
                  "status, discount, net, payout_rate, lotto_name) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                  [(camp["draw_date"], ts, seller["username"], me["id"], me["username"], "User", bill_no, r[3], r[5], r[4], r[9], r[7], r[8], r[6],
                    camp["lotto_name"]) for r in rows])
    c.execute("INSERT INTO DealerForwards (dealer, bill_no, lotto_name, draw_date, total_amount, total_net, by_user, created_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
              (me["username"], bill_no, camp["lotto_name"], camp["draw_date"], round(sum(r[4] for r in rows), 2), round(total_net, 2), me["username"],
               get_thai_time().strftime("%Y-%m-%d %H:%M:%S")))
    log_action(c, me, "dealer_forward", bill_no, f"ตัดส่ง {seller['username']} · {camp['lotto_name']} งวด {camp['draw_date']} · {len(rows)} รายการ", total_net)
    msg = f"ตัดส่งเจ้าแล้ว: บิล {bill_no} ยอด {sum(r[4] for r in rows):,.2f} (สุทธิ {total_net:,.2f}) ส่งให้ {seller['username']} · {len(rows)} รายการ"
    if rejected:
        msg += " · เลขปิดรับไม่ได้ส่ง: " + ", ".join(sorted(set(rejected)))[:100]
    return True, msg


_DEALER_HTML = """
<style>.pl{color:#0d6efd;font-weight:bold}.ls{color:#dc3545;font-weight:bold}.bar{height:14px;background:#0d6efd;border-radius:3px}.barwrap{background:#e9ecef;border-radius:3px}</style>
<div class="container-fluid my-3" style="max-width:1250px">
  <div class="d-flex flex-wrap justify-content-between align-items-center mb-2 gap-2">
    <h3 class="fw-bold text-primary m-0">🎯 ระบบเจ้ามือรายย่อย</h3>
    <form method="GET" action="{{ page }}" class="d-flex gap-2 flex-wrap align-items-center">
      {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
      <select name="c" class="form-select form-select-sm" style="max-width:280px" onchange="this.form.submit()">
        {% for o in opts %}<option value="{{ o.value }}" {{ 'selected' if o.value == cur }}>{{ o.label }}</option>{% endfor %}</select>
      {% if dealers|length > 1 %}<select name="d" class="form-select form-select-sm" style="max-width:200px" onchange="this.form.submit()">
        {% for d in dealers %}<option value="{{ d }}" {{ 'selected' if d == dealer }}>{{ d }}</option>{% endfor %}</select>{% endif %}
    </form>
  </div>

  {% if admin_users is not none %}
  <details class="card shadow-sm mb-3"><summary class="card-header fw-bold" style="cursor:pointer">⚙️ กำหนดสิทธิ์เจ้ามือรายย่อย (แอดมิน)</summary>
    <div class="card-body"><div class="row row-cols-2 row-cols-md-4 g-2">
      {% for u in admin_users %}<div class="col"><form method="POST" action="{{ enable_action }}" class="d-flex justify-content-between border rounded p-1 px-2 align-items-center">
        {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
        <input type="hidden" name="username" value="{{ u.username }}"><input type="hidden" name="on" value="{{ 0 if u.on else 1 }}">
        <span class="small">{{ u.username }} <span class="text-muted">({{ u.role }})</span></span>
        <button class="btn btn-sm {{ 'btn-success' if u.on else 'btn-outline-secondary' }}">{{ 'เปิดอยู่' if u.on else 'ปิด' }}</button></form></div>{% endfor %}
    </div></div></details>
  {% endif %}

  {% if note %}<div class="alert alert-info">{{ note }}</div>{% elif not data %}<div class="alert alert-warning">ไม่พบงวด</div>{% else %}
  {% set T = data.tot %}
  <div class="row g-2 mb-3 text-center">
    {% for lbl, val, cls in [('ยอดซื้อจากลูกค้า', T.sales, ''), ('สุทธิที่เก็บจากลูกค้า', T.net_cust, ''), ('เก็บเอง (ถือสู้)', T.kept, 'text-primary'),
        ('ตีออกรวม', T.fwd, 'text-warning'), ('รอส่งตอนนี้', T.send, 'text-danger'), ('กำไรถ้าไม่มีเลขถูก', T.base, 'pl' if T.base >= 0 else 'ls'),
        ('เลวร้ายสุด (บน+ล่าง)', T.worst_profit, 'pl' if T.worst_profit >= 0 else 'ls')] %}
    <div class="col-6 col-md"><div class="card shadow-sm p-2"><div class="small text-muted">{{ lbl }}</div><div class="fs-5 fw-bold {{ cls }}">{{ "{:,.2f}".format(val) }}</div></div></div>{% endfor %}
  </div>
  <div class="small text-muted mb-2">คำนวณจาก: ยอดสุทธิที่เก็บจากลูกค้า − ต้นทุนส่วนที่ตีออก (หักส่วนลดที่ได้จากบริษัท {{ "{:,.2f}".format(T.fwd_disc) }}) − ยอดจ่ายที่เจ้ามือต้องแบกถ้าเลขนั้นออก  ·
    <span class="pl">น้ำเงิน = ยังมีกำไร</span> · <span class="ls">แดง = เสี่ยงขาดทุน</span> · เลขจ่ายครึ่งคิดครึ่งอัตราแล้ว</div>

  <div class="card shadow-sm mb-3 border-success" id="bookSummary"><div class="card-header fw-bold bg-success text-white">📦 สมุดเจ้ามือ: รับเอง / ตัดส่งแล้ว / รอตัดส่ง</div>
    <div class="card-body">
      <div class="row g-2 mb-2 text-center">
        <div class="col-4"><div class="border rounded p-2"><div class="small text-muted">รับเอง (ถือสู้)</div><b class="fs-5 text-primary">{{ "{:,.0f}".format(book.kept_total) }}</b></div></div>
        <div class="col-4"><div class="border rounded p-2"><div class="small text-muted">ตัดส่งเจ้าแล้ว</div><b class="fs-5 text-success">{{ "{:,.0f}".format(book.sent_total) }}</b></div></div>
        <div class="col-4"><div class="border rounded p-2"><div class="small text-muted">รอตัดส่ง (ถ้ากดตอนนี้)</div><b class="fs-5 text-danger">{{ "{:,.0f}".format(book.pend_total) }}</b></div></div>
      </div>
      <div class="row g-3">
      {% for title, key, cls in [('📘 เลขที่เจ้ามือรับเองไว้', 'kept', 'primary'), ('✅ เลขที่ตัดส่งเจ้าไปแล้ว', 'sent', 'success'), ('📤 เลขที่จะตัดส่ง (ถ้ากด "สั่งตัดส่งเจ้า" ตามแผนที่แสดง)', 'pend', 'danger')] %}
        <div class="col-12 col-xl-4"><div class="border border-{{ cls }} rounded h-100"><div class="p-1 px-2 fw-bold small text-{{ cls }}">{{ title }}</div>
          <div class="p-2 small" style="max-height:260px;overflow:auto">
          {% for g in book[key] %}<div class="mb-2"><div class="fw-bold">{{ g.type }} <span class="text-muted fw-normal">· {{ g.n }} เลข · รวม {{ "{:,.0f}".format(g.total) }}</span></div>
            <div style="font-family:monospace;word-break:break-word">{{ g.text }}</div></div>
          {% else %}<span class="text-muted">— ไม่มี —</span>{% endfor %}</div></div></div>
      {% endfor %}
      </div>
      <div class="small text-muted mt-2">รูปแบบ <code>เลข=ยอด</code> (ตัวละกี่บาท) แยกตามประเภท · ยอดรับเอง/ตัดส่งเปลี่ยนตามแผนที่ตั้ง (ลองปรับ % สู้หรือแถบเพดานเพื่อดูตัวอย่างก่อนกดสั่งตัดส่ง)</div>
      {% if fwd_bills %}<hr class="my-2"><div class="fw-bold small mb-1">🧾 บิลตัดส่งเจ้าที่ออกแล้ว ({{ fwd_bills|length }} ใบ)</div>
      {% for fb in fwd_bills %}<details class="border rounded p-1 px-2 mb-1"><summary class="small"><b>{{ fb.bill_no }}</b> · {{ fb.ts }} · ยอด {{ "{:,.0f}".format(fb.amt) }} · สุทธิ {{ "{:,.2f}".format(fb.net) }}</summary>
        {% for t_, rows_ in fb.by %}<div class="small mt-1"><b>{{ t_ }}</b>: <span style="font-family:monospace">{% for r in rows_ %}{{ r[0] }}={{ "%g"|format(r[1]) }} {% endfor %}</span></div>{% endfor %}</details>{% endfor %}{% endif %}
    </div></div>

  <script>
  function _pf(){document.getElementById('planForm').submit();}
  function pctChg(i){ if(document.getElementById('pct'+i).value){document.getElementById('cap'+i).value='';} _pf(); }
  function capChg(i, fromRange){ if(fromRange){document.getElementById('cap'+i).value=document.getElementById('rg'+i).value;} document.getElementById('pct'+i).value=''; _pf(); }
  function capClr(i){ document.getElementById('cap'+i).value=''; document.getElementById('pct'+i).value=''; _pf(); }
  </script>
  <div class="card shadow-sm mb-3" id="soldTables"><div class="card-header fw-bold d-flex flex-wrap gap-2 align-items-center">📋 วิเคราะห์ตามยอดซื้อจริง แยก 6 ประเภท
      <span class="ms-auto small fw-normal">เรียง: <a href="?{{ sold_qs }}&sort=num">เลข</a> · <a href="?{{ sold_qs }}&sort=amt">ยอดมาก→น้อย</a> · <a href="?{{ sold_qs }}&sort=exp">จ่ายมากสุด</a> · <a href="?{{ sold_qs }}&sort=profit">เสี่ยงขาดทุนสุด</a></span>
      <button type="button" class="btn btn-sm btn-outline-dark" onclick="window.print()">🖨️ พิมพ์</button></div>
    <div class="card-body"><div class="row g-3">
    {% for t in sold_tables %}
      <div class="col-12 col-xl-6"><div class="border rounded">
        <div class="bg-light p-1 px-2 fw-bold small d-flex justify-content-between"><span>{{ t.type }}</span><span>{{ t.rows|length }} เลข · {{ "{:,.0f}".format(t.total) }} บาท</span></div>
        {% if can_edit %}<div class="p-2 border-bottom small" style="background:#f8f9ff">
          <div class="d-flex justify-content-between"><span>ยอดรับสุทธิหมวด <b>{{ "{:,.0f}".format(t.net) }}</b></span><span>อัตราจ่ายเฉลี่ยลูกค้า <b>{{ "%.2f"|format(t.rate) }}</b></span></div>
          <div class="d-flex align-items-center gap-1 my-1"><span>สู้ %</span>
            <input type="number" form="planForm" id="pct{{ t.idx }}" name="pct_{{ t.type }}" min="0" max="100" step="any" value="{{ '%g'|format(t.pct) if t.pct else '' }}" placeholder="Auto" class="form-control form-control-sm" style="width:78px"
              onchange="pctChg({{ t.idx }})">
            <span class="text-muted">→ รับสู้ได้สูงสุด/เลข</span><b>{{ ("{:,.2f}".format(t.limit) if t.limit < 100 else "{:,.0f}".format(t.limit)) if t.limit is not none else '—' }}</b></div>
          <div class="d-flex align-items-center gap-1"><span>เพดาน/เลข</span>
            <input type="range" id="rg{{ t.idx }}" min="0" max="{{ t.smax }}" step="{{ t.sstep }}" value="{{ (t.cap if t.cap is not none else t.smax)|int }}" class="form-range flex-grow-1"
              oninput="document.getElementById('cap{{ t.idx }}').value=this.value" onchange="capChg({{ t.idx }}, true)">
            <input type="number" form="planForm" id="cap{{ t.idx }}" name="cap_{{ t.type }}" min="0" step="any" value="{{ '%g'|format(t.cap) if (t.cap is not none and not t.pct) else '' }}" placeholder="ไม่จำกัด" class="form-control form-control-sm" style="width:88px" onchange="capChg({{ t.idx }}, false)">
            <button type="button" class="btn btn-sm btn-outline-secondary py-0" title="ไม่จำกัด" onclick="capClr({{ t.idx }})">∞</button></div>
        </div>{% endif %}
        <div style="max-height:340px;overflow:auto"><table class="table table-sm table-striped mb-0 small text-end">
          <thead class="table-dark" style="position:sticky;top:0"><tr><th class="text-center">เลข</th><th>ยอดซื้อ</th><th>เก็บเอง</th><th>ตีออก</th><th>จ่ายถ้าถูก</th><th>กำไร/ขาดทุน</th><th title="กำไร/ขาดทุนรวมทุกประเภท ถ้าเลขนี้ออกรางวัล (กรณีเลวร้ายสุด)">รวมทุกประเภท<br>ถ้าเลขนี้ออก</th></tr></thead><tbody>
          {% for r in t.rows %}<tr><td class="fw-bold text-center">{{ r.num }}</td><td>{{ "{:,.0f}".format(r.amt) }}</td><td>{{ "{:,.0f}".format(r.kept) }}</td>
            <td class="text-warning">{{ "{:,.0f}".format(r.fwd) if r.fwd else '' }}</td><td>{{ "{:,.0f}".format(r.exp) }}</td>
            <td class="{{ 'pl' if r.profit >= 0 else 'ls' }}">{{ "{:,.0f}".format(r.profit) }}</td>
            <td class="{{ 'pl' if r.cprofit >= 0 else 'ls' }}" title="เลขที่ออกที่เลวร้ายสุด: {{ r.cnum }}">{{ "{:,.0f}".format(r.cprofit) }}{% if r.cnum != r.num %}<div class="text-muted" style="font-size:.7rem">เมื่อออก {{ r.cnum }}</div>{% endif %}</td></tr>
          {% else %}<tr><td colspan="7" class="text-center text-muted">ไม่มียอด</td></tr>{% endfor %}</tbody>
          <tfoot><tr class="fw-bold"><td class="text-center">รวม</td><td>{{ "{:,.2f}".format(t.total) }}</td><td>{{ "{:,.0f}".format(t.kept) }}</td><td>{{ "{:,.0f}".format(t.fwd) }}</td><td></td><td></td><td></td></tr></tfoot></table></div>
      </div></div>
    {% endfor %}
    </div>
    <div class="small text-muted mt-2">แสดงเฉพาะเลขที่ซื้อจริง · <b>จ่ายถ้าถูก</b> = ยอดที่เจ้ามือต้องจ่ายสุทธิ (หลังหักส่วนที่ตีออก) ถ้าเลขนี้ถูกในประเภทนี้อย่างเดียว · <b>กำไร/ขาดทุน</b> = กำไรสุทธิทั้งงวดถ้าเกิดเหตุนั้น (สีน้ำเงิน=ยังกำไร, แดง=ขาดทุน) · รวมทุกประเภท {{ "{:,.2f}".format(sold_grand) }} บาท (ต้องตรง "ยอดซื้อจากลูกค้า")<br>
      การถูกรางวัลจริงเกิดหลายประเภทพร้อมกัน (เช่น 123 ถูก 3ตัวตรง+2ตัวบน 23+วิ่ง) — ดูผลรวมทุกประเภทต่อเลขที่ออกได้ในส่วน "วิเคราะห์รวมตามเลขที่ออก" ด้านล่าง</div></div></div>

  {% if can_edit %}
  <form method="POST" action="{{ keyin_action }}" class="card shadow-sm p-3 mb-3 border-warning">
    {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}<input type="hidden" name="c" value="{{ cur }}">
    <h5 class="fw-bold">⚡ คีย์โพยเข้า <span class="badge bg-success">🎯 สมุดเจ้ามือรายย่อย ของ {{ dealer }}</span> <span class="small text-muted fw-normal">(งวดที่เลือกด้านบน)</span></h5>
    <div class="small text-muted mb-1">โพยที่คีย์ตรงนี้ <b>เข้าสมุดเจ้ามือเสมอ</b> (นับในยอดรับ/ตัดส่งด้านล่าง) · ไม่ต้องเลือกลูกค้าก็ได้ — ระบบเก็บเป็น "{{ default_customer }}"</div>
    <div class="row g-2">
      <div class="col-md-3"><label class="form-label small fw-bold mb-0">ลูกค้า</label>
        <select name="customer_id" class="form-select"><option value="">— ไม่ระบุลูกค้า (เข้าสมุดเจ้ามือ) —</option>{% for u in customers %}<option value="{{ u.id }}">{{ u.name }}</option>{% endfor %}</select></div>
      <div class="col-md-9"><label class="form-label small fw-bold mb-0">โพย (เลข=บน*ล่าง · คั่นด้วย , หรือขึ้นบรรทัดใหม่ · เช่น <code>14,41=10*10</code> / <code>123=50</code> / <code>456=0*50</code>)</label>
        <textarea name="quick_text" id="quickText" rows="3" class="form-control" style="font-family:monospace" placeholder="14,41=10*10&#10;123=100&#10;456=0*50"></textarea></div>
    </div>
    <div class="d-flex flex-wrap gap-2 mt-2 align-items-center">
      <button name="op" value="bill" class="btn btn-warning fw-bold" onclick="return confirm('ออกบิลทันที?')">🧾 ออกบิลทันที</button>
      <button name="op" value="draft" class="btn btn-outline-secondary">➕ เพิ่มเป็นโพยร่าง (ไปออกบิลทีหลัง)</button>
      <span class="small text-muted">ตรวจเลขอั้น/จ่ายครึ่ง/เพดานรับรายเลข/เครดิต/เวลาปิดรับเหมือนหน้าบันทึกโพย · {% if not customers %}ยังไม่มีลูกค้าที่ตั้งชื่อไว้ — เพิ่มที่เมนูจัดการลูกค้า (หรือคีย์โดยไม่ระบุชื่อได้เลย){% endif %}</span>
    </div>
    {{ import_html|safe }}
  </form>
  <div class="card shadow-sm mb-3"><div class="card-header fw-bold d-flex justify-content-between"><span>🧾 บิลล่าสุดในสมุดเจ้ามือ (งวดนี้)</span><span class="small fw-normal text-muted">{{ recent_bills|length }} ใบล่าสุด</span></div>
    <div class="card-body py-2">
    {% for b in recent_bills %}<details class="border rounded p-1 px-2 mb-1" {{ 'open' if loop.first }}><summary class="small"><b>{{ b.bill_no }}</b> · {{ b.ts }} · {{ b.cust }} · {{ b.cnt }} รายการ · ยอด {{ "{:,.0f}".format(b.amt) }} · สุทธิ {{ "{:,.2f}".format(b.net) }}</summary>
      <table class="table table-sm table-bordered text-center mb-1 mt-1 small" style="max-width:520px"><thead class="table-light"><tr><th>เลข</th><th>ประเภท</th><th>ยอด</th><th>สถานะ</th></tr></thead><tbody>
      {% for l in b.lines %}<tr><td class="fw-bold">{{ l.num }}</td><td>{{ l.type }}</td><td>{{ "{:,.0f}".format(l.amt) }}</td><td>{{ l.st }}</td></tr>{% endfor %}</tbody></table></details>
    {% else %}<span class="text-muted small">ยังไม่มีบิลในสมุดเจ้ามือของงวดนี้</span>{% endfor %}
    </div></div>
  <form method="GET" action="{{ page }}" class="card shadow-sm p-3 mb-3 border-primary" id="planForm">
    {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
    <input type="hidden" name="c" value="{{ cur }}"><input type="hidden" name="preview" value="1">
    <h5 class="fw-bold">🧮 ตั้งเพดานรับ / ยอดสู้ {% if preview %}<span class="badge bg-warning text-dark">กำลังดูตัวอย่าง — ยังไม่ได้บันทึก</span>{% endif %}</h5>
    <div class="row g-3 align-items-end">
      <div class="col-md-4"><label class="form-label small fw-bold mb-0">ถือสู้ % ของยอดซื้อแต่ละเลข: <b id="kv">{{ "%g"|format(plan.keep) }}</b>%</label>
        <input type="range" min="0" max="100" step="5" name="keep" value="{{ plan.keep }}" class="form-range" oninput="document.getElementById('kv').textContent=this.value" onchange="this.form.submit()">
        <div class="small text-muted">เช่น 70–80% = เก็บเอง 70–80% ส่งออกที่เหลือ</div></div>
      <div class="col-md-4"><label class="form-label small fw-bold mb-0">ยอดสู้: จ่ายสุทธิสูงสุดต่อเลขที่ออก (บาท)</label>
        <input type="number" min="0" step="any" name="budget" value="{{ ('%g'|format(plan.budget)) if plan.budget else '' }}" class="form-control" placeholder="เช่น 30000" onchange="this.form.submit()">
        <input type="range" min="0" max="{{ slider_max }}" step="{{ slider_step }}" value="{{ plan.budget or 0 }}" class="form-range mt-1" oninput="this.form.budget.value=this.value" onchange="this.form.submit()"></div>
      <div class="col-md-4"><div class="small text-muted">ปรับ 2 ช่องนี้แล้วระบบแสดงผลตัวอย่างทันที (ป้ายเลวร้ายสุดข้างปุ่มอัปเดตตาม) ถ้าพอใจกด "ตั้งเพดานทุกหมวดจากงบรวม" เพื่อบันทึก</div></div>
    </div>
    <div class="row g-2 mt-1 align-items-end">
      <div class="col-6 col-md-3"><label class="form-label small fw-bold mb-0">เพดานขั้นต่ำต่อเลข (บาท)</label>
        <input type="number" min="0" step="any" name="cap_min" value="{{ '%g'|format(plan.cap_min if plan.cap_min is not none else 50) }}" class="form-control form-control-sm" onchange="this.form.submit()"></div>
      <div class="col-6 col-md-3"><label class="form-label small fw-bold mb-0">ปัดเพดานลงเป็นขั้น (บาท)</label>
        <input type="number" min="0" step="any" name="cap_step" value="{{ '%g'|format(plan.cap_step if plan.cap_step is not none else 10) }}" class="form-control form-control-sm" onchange="this.form.submit()"></div>
      <div class="col-md-6 small text-muted">ใช้กับเพดานที่มาจาก "สู้ %": ไม่ให้ต่ำกว่าขั้นต่ำ (ช่วงต้นงวดยอดน้อยจะไม่ตีออกเกือบหมด) และปัดเป็นเลขกลม · ยอดรับสุทธิเปลี่ยนตามยอดขายที่เข้ามา — <b>กดคำนวณ/บันทึกใหม่ช่วงใกล้ปิดรับ</b></div>
    </div>
    <div class="small text-muted mt-2">เพดานรายประเภทและ % สู้ ตั้งได้ที่แถบเลื่อนในตาราง "วิเคราะห์ตามยอดซื้อจริง" ด้านบน (ปรับแล้วระบบวิเคราะห์ใหม่ทันที — กดบันทึกด้านล่างเมื่อพอใจ)</div>
    <div class="d-flex flex-wrap gap-2 mt-3">
      <button class="btn btn-outline-primary fw-bold">👁️ ดูตัวอย่าง</button>
      <button formmethod="POST" formaction="{{ plan_action }}" name="op" value="auto" class="btn btn-success fw-bold">✅ ตั้งเพดานทุกหมวดจากงบรวม (ใช้ค่านี้)</button>
      <span class="badge {{ 'bg-success' if T.worst_profit >= 0 else 'bg-danger' }} fs-6" title="กำไร/ขาดทุนเลวร้ายสุด (ฝั่งบน+ล่าง) ตามแผนที่แสดงอยู่ตอนนี้">เลวร้ายสุดตอนนี้: {{ "{:,.0f}".format(T.worst_profit) }}</span>
      <span class="input-group" style="max-width:360px"><input type="number" min="0" step="any" name="target_send" class="form-control" placeholder="ยอดส่งออกเพิ่มที่ต้องการ (บาท)">
        <button formmethod="POST" formaction="{{ plan_action }}" name="op" value="spread" class="btn btn-info fw-bold" title="ลดเลขที่เสี่ยงสุดก่อน จนยอดส่งออกรวมได้ตามเป้า">⚖️ กระจายเลข</button></span>
      <button formmethod="POST" formaction="{{ plan_action }}" name="op" value="caps" class="btn btn-outline-success fw-bold">💾 บันทึกเฉพาะ % และเพดานต่อประเภท</button>
      <button formmethod="POST" formaction="{{ plan_action }}" name="op" value="clear" class="btn btn-outline-secondary" onclick="return confirm('ล้างแผนของงวดนี้?')">ล้างแผน</button>
      <span class="flex-grow-1"></span>
      <button formmethod="POST" formaction="{{ fwd_action }}" class="btn btn-danger fw-bold" {{ 'disabled' if not send_saved }}
        onclick="return confirm('สั่งตัดส่งเจ้า? จะสร้างบิลซื้อกับ upline ยอด {{ "{:,.2f}".format(send_saved) }} (ตามแผนที่บันทึกไว้ ไม่ใช่ตัวอย่าง)')">📤 สั่งตัดส่งเจ้า ({{ "{:,.0f}".format(send_saved) }})</button>
    </div>
    {% if preview %}<div class="small text-warning mt-1">⚠️ "สั่งตัดส่งเจ้า" ใช้แผนที่ <b>บันทึกแล้ว</b> เท่านั้น — กด "ใช้ค่านี้" ก่อนถ้าต้องการใช้ตัวอย่างนี้</div>{% endif %}
  </form>
  {% endif %}

  <div class="d-flex flex-wrap gap-2 align-items-center mb-2">
    <form method="GET" action="{{ page }}" class="d-flex gap-2 align-items-center flex-wrap">
      {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
      <input type="hidden" name="c" value="{{ cur }}"><input type="hidden" name="d" value="{{ dealer }}">
      {% if preview %}<input type="hidden" name="preview" value="1"><input type="hidden" name="keep" value="{{ plan.keep }}"><input type="hidden" name="budget" value="{{ plan.budget or '' }}">{% endif %}
      <span class="small fw-bold">เรียง:</span>
      <select name="sort" class="form-select form-select-sm" style="width:auto" onchange="this.form.submit()">
        {% for v, l in [('num','ตามเลข'),('amt','ตามยอดซื้อ (มาก→น้อย)'),('exp','ตามยอดจ่ายถ้าออก (มาก→น้อย)'),('profit','ตามกำไร (ขาดทุนสุดก่อน)')] %}<option value="{{ v }}" {{ 'selected' if v == sort }}>{{ l }}</option>{% endfor %}</select>
      <label class="small"><input type="checkbox" name="all" value="1" {{ 'checked' if show_all }} onchange="this.form.submit()"> แสดงทุกเลข</label>
    </form>
    <a class="btn btn-sm btn-outline-dark ms-auto" target="_blank" href="{{ summary_url }}">🖨️ ใบปะหน้า/สรุปเก็บเงิน</a>
  </div>
  {% if can_edit %}
  <details class="card shadow-sm mb-3" {{ 'open' if blocks }}><summary class="card-header fw-bold" style="cursor:pointer">🚫 เลขอั้น / จ่ายครึ่ง ของเจ้ามือเอง (มีผลกับลูกค้าของคุณเท่านั้น)</summary>
    <div class="card-body">
      <form method="POST" action="{{ block_action }}" class="row g-2 align-items-end mb-2">
        {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}<input type="hidden" name="c" value="{{ cur }}">
        <div class="col-md-5"><label class="form-label small fw-bold mb-0">เลข (1-3 หลัก คั่นด้วยเว้นวรรค/คอมม่า)</label><input name="nums" class="form-control" placeholder="12 21 456"></div>
        <div class="col-auto"><select name="status" class="form-select"><option>ปิดรับ</option><option>จ่ายครึ่ง</option></select></div>
        <div class="col-auto"><button name="op" value="add" class="btn btn-danger">➕ เพิ่ม</button></div>
        <div class="col-auto"><a class="btn btn-outline-dark" target="_blank" href="{{ summary_url }}&view=blocks">🖨️ ตารางสำหรับลูกค้า</a></div>
      </form>
      {% for b in blocks %}
      <form method="POST" action="{{ block_action }}" class="d-inline">{% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
        <input type="hidden" name="c" value="{{ cur }}"><input type="hidden" name="num" value="{{ b.num }}"><input type="hidden" name="op" value="del">
        <button class="btn btn-sm {{ 'btn-danger' if b.status == 'ปิดรับ' else 'btn-warning' }} me-1 mb-1" title="{{ b.status }} — กดเพื่อลบ">{{ b.num }} {{ '🚫' if b.status == 'ปิดรับ' else '½' }} ✕</button></form>
      {% else %}<span class="text-muted small">ยังไม่มีเลขอั้นของคุณ (เลขอั้นของระบบ/บริษัทใช้กับทุกคนอยู่แล้ว)</span>{% endfor %}
      <hr class="my-2"><b class="small">🔢 เพดานรับรายเลข (ยอดรวมทุกประเภทต่อเลข จากลูกค้าทั้งหมดของคุณ)</b>
      <form method="POST" action="{{ block_action }}" class="row g-2 align-items-end my-1">
        {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}<input type="hidden" name="c" value="{{ cur }}">
        <div class="col-md-4"><input name="nums" class="form-control form-control-sm" placeholder="เลข เช่น 12 21 456"></div>
        <div class="col-md-3"><input name="cap" type="number" min="0" step="any" class="form-control form-control-sm" placeholder="เพดานรับ (บาท)"></div>
        <div class="col-auto"><button name="op" value="capadd" class="btn btn-sm btn-primary">➕ ตั้งเพดาน</button></div></form>
      {% for b in caps %}
      <form method="POST" action="{{ block_action }}" class="d-inline">{% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
        <input type="hidden" name="c" value="{{ cur }}"><input type="hidden" name="num" value="{{ b.num }}"><input type="hidden" name="op" value="capdel">
        <button class="btn btn-sm {{ 'btn-danger' if b.used >= b.cap else 'btn-outline-primary' }} me-1 mb-1" title="กดเพื่อลบเพดาน">{{ b.num }} · {{ "{:,.0f}".format(b.used) }}/{{ "{:,.0f}".format(b.cap) }} ✕</button></form>
      {% endfor %}
      <div class="small text-muted mt-1">เลขอั้นเฉพาะเจ้ามือถูกตรวจตอนคีย์โพย/คีย์ด่วน/แชท และตรวจเลขปิดรับซ้ำตอนออกบิล · กดที่เลขเพื่อลบ</div>
    </div></details>
  <details class="card shadow-sm mb-3"><summary class="card-header fw-bold" style="cursor:pointer">📤 ส่งสรุป (อีเมล / แชทลูกค้า)</summary>
    <div class="card-body"><form method="POST" action="{{ send_action }}" class="row g-2 align-items-end">
      {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}<input type="hidden" name="c" value="{{ cur }}">
      <div class="col-md-5"><label class="form-label small fw-bold mb-0">อีเมลผู้รับ (คั่นหลายอีเมลด้วย , )</label><input name="to" class="form-control" placeholder="name@example.com"></div>
      <div class="col-auto"><button name="op" value="mail" class="btn btn-primary">✉️ ส่งใบปะหน้าทางอีเมล</button></div>
      <div class="col-auto"><button name="op" value="chat" class="btn btn-success" onclick="return confirm('ส่งยอดเก็บเงินให้ลูกค้าทุกคนที่ผูกแชทไว้?')">💬 ส่งยอดเก็บเงินให้ลูกค้าทางแชท</button></div>
      <div class="col-12 small text-muted">ตั้งค่าอีเมลของคุณได้ที่เมนู ✉️ ตั้งค่าอีเมล (ตั้งครั้งเดียว ระบบจำไว้) · แชท LINE/Messenger/Telegram ตั้งที่ 🔗 เชื่อมต่อแชท</div>
    </form></div></details>
  {% endif %}

  <details class="mb-3"><summary class="fw-bold fs-6 mb-2" style="cursor:pointer">🎲 วิเคราะห์รวมตามเลขที่ออก (ผลรวมทุกประเภทพร้อมกัน) — กดเพื่อเปิด</summary>
  <div class="row g-3">
    <div class="col-lg-7"><h6 class="fw-bold">ฝั่งบน (3 ตัวตรง/โต๊ด · 2 ตัวบน · วิ่งบน) — วิเคราะห์ "ถ้าออกเลขนี้" 000–999</h6>
      <div class="alert alert-secondary py-1 px-2 small mb-1">ตารางนี้ไม่ใช่รายการที่ลูกค้าซื้อ แต่คือ <b>เลขที่อาจออกรางวัล</b> แต่ละเลข พร้อมยอดซื้อที่จะถูกรางวัล <u>ถ้าเลขนี้ออก</u> (รวม 3ตัวตรง/โต๊ด, 2ตัวบน และเลขวิ่งที่อยู่ในเลขนั้น เช่น ซื้อ 2ตัวบน 02 = 550 จะไปอยู่ในเลข 002, 102, 202 ... 902 ทุกตัวที่ลงท้ายด้วย 02) · ดูรายการที่ซื้อจริงในตาราง 📋 ยอดซื้อรายเลข ด้านบน · ตารางแสดงเฉพาะเลขที่มียอด</div>
      {{ table(data.tops)|safe }}</div>
    <div class="col-lg-5"><h6 class="fw-bold">ฝั่งล่าง (2 ตัวล่าง · วิ่งล่าง) — "ถ้าออกเลขนี้" 00–99</h6>{{ table(data.bots)|safe }}
      <h6 class="fw-bold mt-3">📊 เลขยอดซื้อสูงสุด 15 อันดับ (ฝั่งบน)</h6>
      {% for x in chart %}<div class="d-flex align-items-center gap-2 small mb-1"><span style="width:38px"><b>{{ x.num }}</b></span>
        <div class="barwrap flex-grow-1"><div class="bar" style="width:{{ x.pct }}%"></div></div><span style="width:90px" class="text-end">{{ "{:,.0f}".format(x.amt) }}</span></div>
      {% else %}<div class="text-muted small">ยังไม่มียอดซื้อ</div>{% endfor %}</div>
  </div></details>
  {% endif %}
</div>
"""

_D_TABLE = """<div class="table-responsive" style="max-height:560px;overflow:auto"><table class="table table-sm table-bordered text-center align-middle mb-1" style="font-size:.85rem">
<thead class="table-dark sticky-top"><tr><th>เลขที่อาจออก</th><th>ยอดซื้อที่ถูกรางวัล</th><th>เก็บเอง</th><th>ตีออก</th><th>จ่ายถ้าออก</th><th>กำไร/ขาดทุน</th></tr></thead><tbody>
{% for x in rows %}<tr><td><b>{{ x.num }}</b></td><td>{{ "{:,.0f}".format(x.amt) }}</td><td>{{ "{:,.0f}".format(x.kept) }}</td><td>{{ "{:,.0f}".format(x.fwd) }}</td>
<td>{{ "{:,.0f}".format(x.exp) }}</td><td class="{{ 'pl' if x.profit >= 0 else 'ls' }}">{{ "{:,.0f}".format(x.profit) }}</td></tr>
{% else %}<tr><td colspan="6" class="text-muted">ไม่มีข้อมูล</td></tr>{% endfor %}</tbody></table></div>
{% if more %}<div class="small text-muted">แสดง {{ rows|length }} จาก {{ total }} เลข — ติ๊ก "แสดงทุกเลข" เพื่อดูทั้งหมด</div>{% endif %}"""


def render_dealer(c, me, page, hidden, qs, q, urls):
    """หน้าหลักเจ้ามือรายย่อย  q = query params (dict)  urls = {plan, forward, enable, summary}"""
    mine = is_dealer(c, me["id"])
    is_admin = me["role"] == "Admin"
    c.execute("SELECT username FROM Users WHERE COALESCE(dealer_enabled,FALSE)=TRUE ORDER BY username")
    all_dealers = [r[0] for r in c.fetchall()]
    sub = set(get_subtree(c, me["username"]))
    dealers = [d for d in all_dealers if is_admin or d in sub]
    dname = q.get("d") or (me["username"] if mine else (dealers[0] if dealers else ""))
    admin_users = None
    if is_admin:
        c.execute("SELECT username, role, COALESCE(dealer_enabled,FALSE) FROM Users WHERE LOWER(role)<>'admin' ORDER BY username LIMIT 500")
        admin_users = [{"username": r[0], "role": r[1], "on": r[2]} for r in c.fetchall()]
    camp, cur, opts = _d_campaign(c, q.get("c", ""))
    base = {"page": page, "hidden": hidden, "opts": opts, "cur": cur, "dealers": dealers or [dname], "dealer": dname, "admin_users": admin_users,
            "enable_action": urls["enable"], "data": None, "note": None, "can_edit": False, "types": _D_TYPES}
    dealer = dealer_can_view(c, me, dname) if dname else None
    if not dealer or not is_dealer(c, dealer["id"]):
        base["note"] = ("ยังไม่มีผู้ใช้ที่ได้รับสิทธิ์เจ้ามือรายย่อย — แอดมินเปิดสิทธิ์ได้ที่แผง ⚙️ ด้านบน" if is_admin else
                        "บัญชีของคุณยังไม่ได้รับสิทธิ์เจ้ามือรายย่อย กรุณาติดต่อแอดมิน")
        return _Jinja(_DEALER_HTML, autoescape=True).render(**base, table=lambda r: "", plan=_d_default_plan(), chart=[], sort="num", show_all=False,
                                                            preview=False, summary_url="", plan_action="", fwd_action="", slider_max=0, slider_step=1000, send_saved=0, send_action="", blocks=[], caps=[], block_action="", customers=[], keyin_action="", import_html="", default_customer="", recent_bills=[], fwd_bills=[], book=None, sold_tables=[], sold_grand=0, sold_qs="")
    if not camp:
        base["note"] = "ยังไม่มีงวดหวย"
        return _Jinja(_DEALER_HTML, autoescape=True).render(**base, table=lambda r: "", plan=_d_default_plan(), chart=[], sort="num", show_all=False,
                                                            preview=False, summary_url="", plan_action="", fwd_action="", slider_max=0, slider_step=1000, send_saved=0, send_action="", blocks=[], caps=[], block_action="", customers=[], keyin_action="", import_html="", default_customer="", recent_bills=[], fwd_bills=[], book=None, sold_tables=[], sold_grand=0, sold_qs="")
    plan = dealer_plan_load(c, dealer, camp)
    st = dealer_state(c, dealer, camp, cur)
    send_saved = dealer_compute(st, plan)["tot"]["send"]
    preview = bool(q.get("preview")) and dealer["id"] == me["id"]
    if preview:
        k, b = _f(q.get("keep"), plan["keep"]), _f(q.get("budget"))
        plan = dict(plan, keep=min(k, 100.0), budget=b, over=dealer_auto(st, min(k, 100.0), b) if b else {})
        plan["caps"], plan["pcts"], plan["cap_min"], plan["cap_step"] = dealer_caps_from(st, q.get)
    data = dealer_compute(st, plan)
    sort, show_all = q.get("sort", "num"), bool(q.get("all"))
    keyf = {"num": lambda x: x["num"], "amt": lambda x: -x["amt"], "exp": lambda x: -x["exp"], "profit": lambda x: x["profit"]}.get(sort, lambda x: x["num"])
    LIM = 150
    tbl = _Jinja(_D_TABLE, autoescape=True)

    def table(rows):
        rs = sorted(rows, key=keyf)
        return tbl.render(rows=rs if show_all else rs[:LIM], more=(not show_all and len(rs) > LIM), total=len(rs))
    # --- บิลล่าสุดในสมุดเจ้ามือ / บิลตัดส่ง / สรุปรับเอง-ส่ง
    where_b, wargs_b = _sales_filter(c, cur)
    recent_bills, fwd_bills = [], []
    c.execute("SELECT bill_no, MIN(timestamp), MAX(customer_name), COUNT(*), COALESCE(SUM(amount),0), COALESCE(SUM(net),0), MAX(id) FROM Transactions "
              "WHERE username=%s AND COALESCE(customer_type,'Customer')='Customer'" + where_b + " GROUP BY bill_no ORDER BY MAX(id) DESC LIMIT 8", (dealer["username"], *wargs_b))
    for bn, ts, cn, cnt, amt, net, _mx in c.fetchall():
        c.execute("SELECT num, type, amount, status FROM Transactions WHERE bill_no=%s ORDER BY id", (bn,))
        recent_bills.append({"bill_no": bn, "ts": ts, "cust": cn, "cnt": cnt, "amt": float(amt), "net": float(net),
                             "lines": [{"num": r[0], "type": r[1], "amt": float(r[2]), "st": r[3]} for r in c.fetchall()]})
    c.execute("SELECT bill_no, created_at, total_amount, total_net FROM DealerForwards WHERE dealer=%s AND lotto_name=%s AND draw_date=%s ORDER BY id DESC LIMIT 20",
              (dealer["username"], camp["lotto_name"], camp["draw_date"]))
    for bn, ts, ta, tn in c.fetchall():
        c.execute("SELECT type, num, SUM(amount) FROM Transactions WHERE bill_no=%s GROUP BY type, num ORDER BY type, num", (bn,))
        by = {}
        for t_, n_, a_ in c.fetchall():
            by.setdefault(t_, []).append((n_, float(a_)))
        fwd_bills.append({"bill_no": bn, "ts": ts, "amt": float(ta or 0), "net": float(tn or 0), "by": [(t_, by[t_]) for t_ in _D_TYPES if t_ in by]})
    kept_by, pend_by, sent_by = {}, {}, {}
    for (n_, t_), v in data["items"].items():
        if v["kept"] > 0:
            kept_by.setdefault(t_, []).append((n_, v["kept"]))
        if v["send"] > 0.004:
            pend_by.setdefault(t_, []).append((n_, v["send"]))
    for (n_, t_), v in st["fwd"].items():
        if v["amt"] > 0:
            sent_by.setdefault(t_, []).append((n_, v["amt"]))

    def _pack(dct):
        out = []
        for t_ in _D_TYPES:
            rows_ = sorted(dct.get(t_, []), key=lambda r: (-r[1], r[0]))
            if rows_:
                out.append({"type": t_, "n": len(rows_), "total": sum(r[1] for r in rows_), "rows": rows_,
                            "text": " ".join(f"{r[0]}={r[1]:g}" for r in sorted(rows_))})
        return out
    book = {"kept": _pack(kept_by), "pend": _pack(pend_by), "sent": _pack(sent_by),
            "kept_total": sum(r[1] for v in kept_by.values() for r in v), "pend_total": sum(r[1] for v in pend_by.values() for r in v),
            "sent_total": sum(r[1] for v in sent_by.values() for r in v)}
    sold_tables = []
    base_p = data["tot"]["base"]
    tmap = {x["num"]: x["exp"] for x in data["tops"]}
    bmap = {x["num"]: x["exp"] for x in data["bots"]}
    top_all = list(tmap.items())
    bot_all = list(bmap.items())

    def combined(n, t):
        """(exp รวมทุกประเภท ถ้าเลขนี้ออก — เลวร้ายสุดของผลที่เป็นไปได้, เลขที่ออกที่เลวร้ายสุด)"""
        if t == "3ตัวตรง":
            return tmap.get(n, 0.0), n
        if t == "3ตัวโต๊ด":
            cands = {"".join(p) for p in itertools.permutations(n)}
            return max(((tmap.get(x, 0.0), x) for x in cands))
        if t == "2ตัวบน":
            return max(((tmap.get(f"{h}{n}", 0.0), f"{h}{n}") for h in range(10)))
        if t == "2ตัวล่าง":
            return bmap.get(n, 0.0), n
        pool = top_all if t == "วิ่งบน" else bot_all
        best = max(((e, x) for x, e in pool if n in x), default=(0.0, n))
        return best
    skey = {"amt": lambda r: (-r["amt"], r["num"]), "exp": lambda r: (-r["exp"], r["num"]), "profit": lambda r: (r["profit"], r["num"])}.get(sort, lambda r: r["num"])
    for t in _D_TYPES:
        rs = []
        for (n, tt), v in data["items"].items():
            if tt != t or not (v["amt"] > 0 or v["fwd"] > 0):
                continue
            ce, cn = combined(n, t)
            rs.append({"num": n, "amt": v["amt"], "kept": v["kept"], "fwd": v["fwd"], "exp": v["exp"], "profit": base_p - v["exp"],
                       "cprofit": base_p - ce, "cnum": cn})
        rs.sort(key=skey)
        rate = dealer_avg_rate(st, t)
        net_t = sum(v["net"] for (n, tt), v in st["sold"].items() if tt == t)
        smax = max([r["amt"] for r in rs] + [1.0])
        sstep = 1 if smax <= 1000 else (10 if smax <= 20000 else 100)
        pct = plan.get("pcts", {}).get(t)
        sold_tables.append({"type": t, "rows": rs, "total": sum(r["amt"] for r in rs), "kept": sum(r["kept"] for r in rs), "fwd": sum(r["fwd"] for r in rs),
                            "net": net_t, "rate": rate, "pct": pct,
                            "limit": dealer_pct_cap(st, t, pct, plan.get("cap_min", 50.0), plan.get("cap_step", 10.0)) if pct else None,
                            "cap": plan.get("caps", {}).get(t), "smax": int(math.ceil(smax / sstep) * sstep), "sstep": sstep, "idx": len(sold_tables)})
    top15 = sorted(data["tops"], key=lambda x: -x["amt"])[:15]
    mx = max((x["amt"] for x in top15), default=0) or 1
    est = max(data["tot"]["sales"], 1)
    step = 1000 if est < 500000 else 10000
    slider_max = int(max(100000, est) // step * step)
    return _Jinja(_DEALER_HTML, autoescape=True).render(
        **{**base, "data": data, "can_edit": dealer["id"] == me["id"], "plan": plan, "preview": preview, "sort": sort, "show_all": show_all, "table": table,
           "chart": [{"num": x["num"], "amt": x["amt"], "pct": round(x["amt"] / mx * 100)} for x in top15], "plan_action": urls["plan"], "fwd_action": urls["forward"], "send_action": urls.get("send", ""), "block_action": urls.get("block", ""), "keyin_action": urls.get("keyin", ""), "sold_tables": sold_tables, "sold_grand": sum(t["total"] for t in sold_tables), "sold_qs": "c=" + quote(cur) + "&d=" + quote(dealer["username"]) + qs, "customers": dealer_customers(c, dealer), "default_customer": DEALER_DEFAULT_CUSTOMER, "recent_bills": recent_bills, "fwd_bills": fwd_bills, "book": book, "import_html": import_widget(urls.get("import", "/import-extract")), "blocks": dealer_blocks_list(c, dealer, camp), "caps": dealer_caps_list(c, dealer, camp),
           "summary_url": f"{urls['summary']}?c={quote(cur)}&d={quote(dealer['username'])}{qs}", "slider_max": slider_max, "slider_step": step, "send_saved": send_saved})


def render_dealer_summary(c, me, q):
    """ใบปะหน้า + สรุปยอดเก็บเงิน (หน้าเต็มสำหรับพิมพ์)  view=blocks → ตารางเลขอั้น"""
    if q.get("view") == "blocks":
        return render_dealer_blocks_print(c, me, q)
    dealer = dealer_can_view(c, me, q.get("d") or me["username"])
    camp, cur, _o = _d_campaign(c, q.get("c", ""))
    if not dealer or not camp or not is_dealer(c, dealer["id"]):
        return "<meta charset='utf-8'><p>ไม่พบข้อมูล หรือไม่มีสิทธิ์</p>"
    where, wargs = _sales_filter(c, cur)
    c.execute("SELECT customer_id, MAX(customer_name), COUNT(DISTINCT bill_no), COALESCE(SUM(amount),0), COALESCE(SUM(discount),0), COALESCE(SUM(net),0) "
              "FROM Transactions WHERE username=%s AND COALESCE(customer_type,'Customer')='Customer'" + where + " GROUP BY customer_id ORDER BY MAX(customer_name)",
              (dealer["username"], *wargs))
    custs = [{"name": r[1] or f"#{r[0]}", "bills": r[2], "amt": float(r[3]), "disc": float(r[4]), "net": float(r[5])} for r in c.fetchall()]
    c.execute("SELECT bill_no, total_amount, total_net, created_at FROM DealerForwards WHERE dealer=%s AND lotto_name=%s AND draw_date=%s ORDER BY id",
              (dealer["username"], camp["lotto_name"], camp["draw_date"]))
    fw = [{"bill": r[0], "amt": float(r[1]), "net": float(r[2]), "at": r[3]} for r in c.fetchall()]
    st = dealer_state(c, dealer, camp, cur)
    comp = dealer_compute(st, dealer_plan_load(c, dealer, camp))
    T = comp["tot"]
    upl = dealer_upline(c, dealer)
    html = """<!doctype html><html lang="th"><head><meta charset="utf-8"><title>ใบปะหน้า</title>
<style>body{font-family:Tahoma,'Loma',sans-serif;max-width:820px;margin:20px auto;color:#111}h2{margin:0}table{width:100%;border-collapse:collapse;margin:8px 0}
th,td{border:1px solid #999;padding:4px 8px;text-align:right}th{background:#eee}td:first-child,th:first-child{text-align:left}.c{text-align:center}
.big{font-size:1.15rem;font-weight:bold}@media print{.np{display:none}}</style></head><body>
<div class="np" style="text-align:right"><button onclick="window.print()">🖨️ พิมพ์</button></div>
<div class="c"><h2>ใบปะหน้า / สรุปยอดเก็บเงิน</h2><div>{{ camp }}</div><div>เจ้ามือ: <b>{{ dealer }}</b> · พิมพ์เมื่อ {{ now }}</div></div>
<h4>1) ยอดเก็บเงินจากลูกค้า</h4>
<table><tr><th>ลูกค้า</th><th>บิล</th><th>ยอดซื้อ</th><th>ส่วนลด</th><th>ยอดเก็บ (สุทธิ)</th></tr>
{% for r in custs %}<tr><td>{{ r.name }}</td><td>{{ r.bills }}</td><td>{{ "{:,.2f}".format(r.amt) }}</td><td>{{ "{:,.2f}".format(r.disc) }}</td><td>{{ "{:,.2f}".format(r.net) }}</td></tr>{% endfor %}
<tr class="big"><td>รวม</td><td>{{ custs|sum(attribute='bills') }}</td><td>{{ "{:,.2f}".format(custs|sum(attribute='amt')) }}</td><td>{{ "{:,.2f}".format(custs|sum(attribute='disc')) }}</td><td>{{ "{:,.2f}".format(custs|sum(attribute='net')) }}</td></tr></table>
<h4>2) ยอดที่ตีออกให้ {{ upline }}</h4>
<table><tr><th>เลขที่บิล</th><th>เวลา</th><th>ยอดส่ง</th><th>ยอดสุทธิที่ต้องชำระ</th></tr>
{% for r in fw %}<tr><td>{{ r.bill }}</td><td>{{ r.at }}</td><td>{{ "{:,.2f}".format(r.amt) }}</td><td>{{ "{:,.2f}".format(r.net) }}</td></tr>{% else %}<tr><td colspan="4" class="c">ยังไม่ได้ตีออก</td></tr>{% endfor %}
<tr class="big"><td colspan="2">รวม</td><td>{{ "{:,.2f}".format(fw|sum(attribute='amt')) }}</td><td>{{ "{:,.2f}".format(fw|sum(attribute='net')) }}</td></tr></table>
<h4>3) สรุป</h4>
<table><tr><td>ยอดเก็บจากลูกค้า (สุทธิ)</td><td>{{ "{:,.2f}".format(T.net_cust) }}</td></tr>
<tr><td>หัก ต้นทุนที่ตีออก (สุทธิหลังส่วนลดที่ได้รับ)</td><td>{{ "{:,.2f}".format(T.fwd_net) }}</td></tr>
<tr><td>ส่วนลด/ผลตอบแทนที่ได้จากการตีออก</td><td>{{ "{:,.2f}".format(T.fwd_disc) }}</td></tr>
<tr class="big"><td>คงเหลือก่อนจ่ายรางวัล (ส่วนที่ถือสู้เอง {{ "{:,.2f}".format(T.kept) }} บาท)</td><td>{{ "{:,.2f}".format(T.base) }}</td></tr>
<tr><td>ถ้าเลขเสี่ยงสุดออก (บน+ล่าง) เหลือ</td><td>{{ "{:,.2f}".format(T.worst_profit) }}</td></tr></table>
</body></html>"""
    return _Jinja(html, autoescape=True).render(camp=f"{camp['lotto_name']} งวด {camp['draw_date']}", dealer=dealer["username"], now=get_thai_time().strftime("%d/%m/%Y %H:%M"),
                                               custs=custs, fw=fw, T=T, upline=upl["username"] if upl else "บริษัท")


# ============================================================ ตั้งค่าส่งอีเมล (SMTP) รายผู้ใช้ + ส่งสรุปเจ้ามือทางอีเมล/แชท

import smtplib
import ssl
from email.message import EmailMessage


def _mail_key():
    return hashlib.sha256((SECRET_KEY + "|mail-v1").encode()).digest()


def _stream(key, nonce, n):
    out, i = b"", 0
    while len(out) < n:
        out += hmac.new(key, nonce + i.to_bytes(4, "big"), hashlib.sha256).digest()
        i += 1
    return out[:n]


def secret_encrypt(plain):
    """เข้ารหัสรหัสผ่านที่เก็บใน DB (HMAC-SHA256 stream + MAC, คีย์มาจาก SECRET_KEY) — ถ้าเปลี่ยน SECRET_KEY ต้องกรอกรหัสผ่านใหม่"""
    key, nonce = _mail_key(), secrets.token_bytes(12)
    raw = plain.encode("utf-8")
    ct = bytes(a ^ b for a, b in zip(raw, _stream(key, nonce, len(raw))))
    tag = hmac.new(key, nonce + ct, hashlib.sha256).digest()[:16]
    return base64.urlsafe_b64encode(nonce + tag + ct).decode()


def secret_decrypt(token):
    try:
        data = base64.urlsafe_b64decode(token.encode())
        nonce, tag, ct = data[:12], data[12:28], data[28:]
        key = _mail_key()
        if not hmac.compare_digest(tag, hmac.new(key, nonce + ct, hashlib.sha256).digest()[:16]):
            return None
        return bytes(a ^ b for a, b in zip(ct, _stream(key, nonce, len(ct)))).decode("utf-8")
    except Exception:
        return None


def mail_get(c, username):
    c.execute("SELECT host, port, security, smtp_user, pw_enc, from_name, from_email FROM UserMailSettings WHERE username=%s", (username,))
    r = c.fetchone()
    if not r:
        return None
    return {"host": r[0] or "", "port": r[1] or 587, "security": r[2] or "starttls", "user": r[3] or "", "pw_enc": r[4] or "",
            "from_name": r[5] or "", "from_email": r[6] or ""}


def mail_ready(m):
    return bool(m and m["host"] and m["user"] and m["pw_enc"] and m["from_email"])


_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def mail_save(c, me, form):
    host, user = str(form.get("host", "")).strip(), str(form.get("smtp_user", "")).strip()
    from_email = str(form.get("from_email", "")).strip() or (user if "@" in user else "")
    sec = str(form.get("security", "starttls"))
    try:
        port = int(str(form.get("port", "")).strip() or {"ssl": 465, "starttls": 587}.get(sec, 25))
    except ValueError:
        return False, "พอร์ตไม่ถูกต้อง"
    if not host or not user or sec not in ("ssl", "starttls", "none") or not _EMAIL_RE.match(from_email):
        return False, "กรุณากรอก SMTP host, ชื่อผู้ใช้ และอีเมลผู้ส่งให้ถูกต้อง"
    old = mail_get(c, me["username"])
    pw = str(form.get("smtp_pass", ""))
    pw_enc = secret_encrypt(pw) if pw else (old["pw_enc"] if old else "")
    if not pw_enc:
        return False, "กรุณากรอกรหัสผ่าน SMTP (Gmail ใช้ App password)"
    now = get_thai_time().strftime("%Y-%m-%d %H:%M:%S")
    vals = (host, port, sec, user, pw_enc, str(form.get("from_name", "")).strip()[:100], from_email, now, me["username"])
    c.execute("UPDATE UserMailSettings SET host=%s, port=%s, security=%s, smtp_user=%s, pw_enc=%s, from_name=%s, from_email=%s, updated_at=%s WHERE username=%s", vals)
    if not c.rowcount:
        c.execute("INSERT INTO UserMailSettings (host, port, security, smtp_user, pw_enc, from_name, from_email, updated_at, username) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)", vals)
    return True, "บันทึกการตั้งค่าอีเมลแล้ว — ระบบจะใช้ค่านี้ทุกครั้งจนกว่าคุณจะเปลี่ยน"


def send_mail(c, username, to_list, subject, html, attachments=()):
    """ส่งอีเมลด้วยการตั้งค่า SMTP ของ 'ผู้ใช้คนนั้น'  คืน (ok, ข้อความ)"""
    m = mail_get(c, username)
    if not mail_ready(m):
        return False, "ยังไม่ได้ตั้งค่าอีเมล (เมนู ✉️ ตั้งค่าอีเมล)"
    pw = secret_decrypt(m["pw_enc"])
    if pw is None:
        return False, "อ่านรหัสผ่านอีเมลที่บันทึกไว้ไม่ได้ (SECRET_KEY อาจเปลี่ยน) กรุณาบันทึกรหัสผ่านใหม่"
    to_list = [t for t in to_list if _EMAIL_RE.match(t)]
    if not to_list:
        return False, "ไม่มีอีเมลผู้รับที่ถูกต้อง"
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = f"{m['from_name']} <{m['from_email']}>" if m["from_name"] else m["from_email"]
    msg["To"] = ", ".join(to_list)
    msg.set_content("กรุณาเปิดอีเมลนี้ด้วยโปรแกรมที่รองรับ HTML")
    msg.add_alternative(html, subtype="html")
    for name, data, mime in attachments:
        mt, _, st = mime.partition("/")
        msg.add_attachment(data, maintype=mt, subtype=st or "octet-stream", filename=name)
    try:
        if m["security"] == "ssl":
            srv = smtplib.SMTP_SSL(m["host"], m["port"], timeout=20, context=ssl.create_default_context())
        else:
            srv = smtplib.SMTP(m["host"], m["port"], timeout=20)
            if m["security"] == "starttls":
                srv.starttls(context=ssl.create_default_context())
        with srv:
            srv.login(m["user"], pw)
            srv.send_message(msg)
    except smtplib.SMTPAuthenticationError:
        return False, "เข้าสู่ระบบอีเมลไม่สำเร็จ (ชื่อผู้ใช้/รหัสผ่านไม่ถูกต้อง — Gmail ต้องใช้ App password)"
    except Exception as e:
        return False, "ส่งอีเมลไม่สำเร็จ: " + str(e)[:120]
    return True, f"ส่งอีเมลถึง {', '.join(to_list)} แล้ว"


_MAIL_HTML = """
<div class="container my-3" style="max-width:720px">
  <h3 class="fw-bold text-primary">✉️ ตั้งค่าอีเมล (SMTP) ของ {{ user }}</h3>
  <div class="alert alert-info small">ตั้งค่าครั้งเดียว ระบบเก็บไว้ในบัญชีของคุณและใช้ทุกครั้งที่ส่งอีเมล (รหัสผ่านถูกเข้ารหัสก่อนเก็บ และไม่แสดงกลับ) · Gmail: เปิดยืนยัน 2 ขั้นตอน แล้วสร้าง "App password" · host <code>smtp.gmail.com</code> พอร์ต 587 แบบ STARTTLS</div>
  <form method="POST" action="{{ action }}" class="card shadow-sm p-3">
    {% for k, v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
    <div class="row g-2">
      <div class="col-md-8"><label class="form-label small fw-bold mb-0">SMTP host</label><input name="host" class="form-control" value="{{ m.host }}" placeholder="smtp.gmail.com" required></div>
      <div class="col-md-4"><label class="form-label small fw-bold mb-0">พอร์ต</label><input name="port" class="form-control" value="{{ m.port }}"></div>
      <div class="col-md-6"><label class="form-label small fw-bold mb-0">การเข้ารหัส</label><select name="security" class="form-select">
        {% for v, l in [('starttls','STARTTLS (587)'),('ssl','SSL/TLS (465)'),('none','ไม่เข้ารหัส (ไม่แนะนำ)')] %}<option value="{{ v }}" {{ 'selected' if v == m.security }}>{{ l }}</option>{% endfor %}</select></div>
      <div class="col-md-6"><label class="form-label small fw-bold mb-0">ชื่อผู้ใช้ (มักเป็นอีเมล)</label><input name="smtp_user" class="form-control" value="{{ m.user }}" required></div>
      <div class="col-md-6"><label class="form-label small fw-bold mb-0">รหัสผ่าน / App password {% if m.has_pw %}<span class="badge bg-success">บันทึกไว้แล้ว</span>{% endif %}</label>
        <input type="password" name="smtp_pass" class="form-control" placeholder="{{ 'เว้นว่าง = ใช้รหัสเดิม' if m.has_pw else '' }}" autocomplete="new-password"></div>
      <div class="col-md-6"><label class="form-label small fw-bold mb-0">อีเมลผู้ส่ง</label><input name="from_email" class="form-control" value="{{ m.from_email }}" placeholder="เหมือนชื่อผู้ใช้ถ้าเว้นว่าง"></div>
      <div class="col-12"><label class="form-label small fw-bold mb-0">ชื่อผู้ส่งที่แสดง</label><input name="from_name" class="form-control" value="{{ m.from_name }}"></div>
    </div>
    <div class="d-flex gap-2 mt-3 flex-wrap">
      <button name="op" value="save" class="btn btn-success fw-bold">💾 บันทึก</button>
      <input name="test_to" class="form-control" style="max-width:260px" placeholder="อีเมลสำหรับทดสอบส่ง">
      <button name="op" value="test" class="btn btn-outline-primary">📨 บันทึกแล้วส่งทดสอบ</button>
    </div>
  </form>
</div>
"""


def render_mail_settings(c, me, action, hidden):
    m = mail_get(c, me["username"]) or {"host": "", "port": 587, "security": "starttls", "user": "", "pw_enc": "", "from_name": "", "from_email": ""}
    m = dict(m, has_pw=bool(m["pw_enc"]))
    return _Jinja(_MAIL_HTML, autoescape=True).render(m=m, action=action, hidden=hidden, user=me["username"])


def mail_settings_apply(c, me, form):
    ok, text = mail_save(c, me, form)
    if ok and form.get("op") == "test":
        ok2, t2 = send_mail(c, me["username"], [str(form.get("test_to", "")).strip()], "ทดสอบส่งอีเมลจากระบบหวย", "<p>ตั้งค่าอีเมลสำเร็จ ✅</p>")
        return ok2, text + " · " + t2
    return ok, text


def dealer_send(c, me, form):
    """ส่งสรุปเจ้ามือ: op=mail (ส่งใบปะหน้าทางอีเมล) | chat (ส่งยอดเก็บเงินให้ลูกค้าแต่ละคนทางแชทที่ผูกไว้)"""
    if not is_dealer(c, me["id"]):
        return False, "บัญชีนี้ไม่มีสิทธิ์เจ้ามือรายย่อย"
    camp, cur, _o = _d_campaign(c, str(form.get("c", "")))
    if not camp:
        return False, "ไม่พบงวด"
    op = str(form.get("op", "mail"))
    if op == "mail":
        to = [x.strip() for x in re.split(r"[,;\s]+", str(form.get("to", ""))) if x.strip()][:5]
        html = render_dealer_summary(c, me, {"c": cur, "d": me["username"]})
        return send_mail(c, me["username"], to, f"สรุปยอด {camp['lotto_name']} งวด {camp['draw_date']}", html,
                         [(f"summary-{camp['draw_date']}.html".replace(" ", "_").replace("/", "-"), html.encode("utf-8"), "text/html")])
    where, wargs = _sales_filter(c, cur)
    c.execute("SELECT customer_id, MAX(customer_name), COALESCE(SUM(amount),0), COALESCE(SUM(discount),0), COALESCE(SUM(net),0) FROM Transactions "
              "WHERE username=%s AND COALESCE(customer_type,'Customer')='Customer'" + where + " GROUP BY customer_id", (me["username"], *wargs))
    sent = fail = 0
    errs = []
    for cid, name, amt, disc, net in c.fetchall():
        c.execute("SELECT channel, external_id FROM ChannelLinks WHERE owner_username=%s AND customer_id=%s", (me["username"], cid))
        links = c.fetchall()
        text = (f"📋 สรุปยอด {camp['lotto_name']} งวด {camp['draw_date']}\nลูกค้า: {name}\nยอดซื้อ {float(amt):,.2f} บาท\n"
                f"ส่วนลด {float(disc):,.2f} บาท\n💰 ยอดที่ต้องชำระ {float(net):,.2f} บาท")
        for ch_name, ext in links:
            ch = chan_get(c, me["username"], ch_name)
            if not ch or not ch["enabled"]:
                continue
            ok, err = send_text(ch_name, ch["cfg"], ext, text)
            sent += 1 if ok else 0
            if not ok:
                fail += 1
                errs.append(err)
    if not sent and not fail:
        return False, "ไม่มีลูกค้าที่ผูกแชทไว้ (ให้ลูกค้าพิมพ์ ผูก รหัส ในแชทก่อน และเปิดการเชื่อมต่อที่เมนู 🔗 เชื่อมต่อแชท)"
    return True, f"ส่งยอดเก็บเงินทางแชทแล้ว {sent} ข้อความ" + (f" · ไม่สำเร็จ {fail}: {errs[0][:80]}" if fail else "")


# ============================================================ นำเข้าโพยจากไฟล์ (Excel / PDF / ข้อความ / รูปภาพ)

IMPORT_MAX_BYTES = 8 * 1024 * 1024


def _normalize_lines(text):
    """แปลงข้อความดิบเป็นรูปแบบ เลข=บน*ล่าง ทีละบรรทัด (บรรทัดที่มี = อยู่แล้วคงเดิม; 'เลข ยอด [ยอด]' แปลงให้)"""
    out = []
    for line in (text or "").replace("\r", "\n").split("\n"):
        line = line.strip()
        if not line:
            continue
        if "=" in line or "＝" in line:
            out.append(line)
            continue
        parts = re.split(r"[\s,;|\t*xX×]+", line)
        if 2 <= len(parts) <= 3 and re.fullmatch(r"\d{1,3}", parts[0]) and all(re.fullmatch(r"\d+(?:\.\d+)?", p) for p in parts[1:]):
            out.append(f"{parts[0]}={parts[1]}*{parts[2] if len(parts) == 3 else 0}")
    return out


def _fmt_num(v):
    return f"{float(v):g}"


def _excel_lines(data):
    import io as _io
    from openpyxl import load_workbook
    wb = load_workbook(_io.BytesIO(data), read_only=True, data_only=True)
    out, lost_zero = [], False
    for ws in wb.worksheets:
        for row in ws.iter_rows(values_only=True):
            cells = [x for x in row if x is not None and str(x).strip() != ""]
            if not cells:
                continue
            strs = [str(x).strip() for x in cells]
            if any("=" in s for s in strs):
                out.append(" ".join(strs))
                continue
            if len(cells) < 2:
                continue
            def numtxt(x):
                if isinstance(x, bool):
                    return None
                if isinstance(x, (int, float)):
                    return str(int(x)) if float(x).is_integer() else None
                s = str(x).strip()
                return s if re.fullmatch(r"\d{1,3}", s) else None
            n = numtxt(cells[0])
            amts = []
            for x in cells[1:3]:
                try:
                    amts.append(float(str(x).replace(",", "")))
                except ValueError:
                    break
            if n is None or not amts or len(n) > 3:
                continue
            if isinstance(cells[0], (int, float)) and len(n) < 3 and ws.title:
                lost_zero = True
            out.append(f"{n}={_fmt_num(amts[0])}*{_fmt_num(amts[1]) if len(amts) > 1 else 0}")
    notes = ["เลขในคอลัมน์แรกเป็นตัวเลข ศูนย์นำหน้าอาจหาย (เช่น 007 → 7) กรุณาตรวจเลข 3 หลักก่อนบันทึก (หรือจัดคอลัมน์เป็นข้อความ)"] if lost_zero else []
    return out, notes


def _pdf_text(data):
    import io as _io
    from pypdf import PdfReader
    r = PdfReader(_io.BytesIO(data))
    return "\n".join((p.extract_text() or "") for p in r.pages[:60])


def _ocr_space(data, filename, key):
    boundary = "----" + secrets.token_hex(8)
    def part(name, val, fn=None, ct=None):
        h = f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"' + (f'; filename="{fn}"' if fn else "") + "\r\n"
        if ct:
            h += f"Content-Type: {ct}\r\n"
        return h.encode() + b"\r\n" + (val if isinstance(val, bytes) else str(val).encode()) + b"\r\n"
    body = part("apikey", key) + part("language", "tha") + part("OCREngine", "2") + part("isTable", "true") + \
        part("file", data, filename or "image.jpg", "application/octet-stream") + f"--{boundary}--\r\n".encode()
    req = urllib.request.Request("https://api.ocr.space/parse/image", data=body, headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
    with urllib.request.urlopen(req, timeout=40) as r:
        j = json.loads(r.read().decode("utf-8"))
    if j.get("IsErroredOnProcessing"):
        raise RuntimeError(str(j.get("ErrorMessage"))[:150])
    return "\n".join(p.get("ParsedText", "") for p in (j.get("ParsedResults") or []))


def import_extract(filename, data, pasted=""):
    """อ่านไฟล์/ข้อความ → (text รูปแบบคีย์ด่วน, notes[])  ผู้ใช้ตรวจแก้ในช่องคีย์ด่วนก่อนบันทึกเสมอ"""
    notes = []
    name = (filename or "").lower()
    if data and len(data) > IMPORT_MAX_BYTES:
        return "", ["ไฟล์ใหญ่เกิน 8MB"]
    try:
        if data and name.endswith((".xlsx", ".xlsm")):
            lines, notes = _excel_lines(data)
        elif data and name.endswith(".pdf"):
            raw = _pdf_text(data)
            lines = _normalize_lines(raw)
            if not raw.strip():
                notes.append("PDF นี้ไม่มีข้อความ (น่าจะเป็นภาพสแกน) — ให้แปลงเป็นรูปภาพแล้วนำเข้าแบบรูป")
        elif data and name.endswith((".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp")):
            key = os.environ.get("OCRSPACE_API_KEY", "")
            if not key:
                return "", ["ยังไม่ได้ตั้งค่า OCRSPACE_API_KEY (คีย์ฟรีจาก ocr.space) — การอ่านรูปจึงปิดอยู่"]
            lines = _normalize_lines(_ocr_space(data, filename, key))
            notes.append("อ่านจากรูปด้วยบริการภายนอก (OCR.space) อาจผิดพลาด — ตรวจทุกบรรทัดก่อนบันทึก")
        elif data:
            lines = _normalize_lines(data.decode("utf-8", "ignore") if not name.endswith(".xls") else "")
            if name.endswith(".xls"):
                notes.append("ไม่รองรับ .xls เก่า กรุณาบันทึกเป็น .xlsx")
        else:
            lines = _normalize_lines(pasted)
    except Exception as e:
        return "", ["อ่านไฟล์ไม่สำเร็จ: " + str(e)[:150]]
    if not lines and not notes:
        notes.append("ไม่พบรายการที่อ่านได้ (ต้องมีเลข 1-3 หลัก ตามด้วยยอด)")
    return "\n".join(lines[:2000]), notes


_IMPORT_JS = """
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
    const r=await fetch('__URL__',{method:'POST',body:fd,credentials:'same-origin'}); const j=await r.json();
    const t=document.getElementById('quickText'); if(j.text){t.value=(t.value?t.value.trim()+'\\n':'')+j.text; t.dispatchEvent(new Event('input'));}
    m.textContent=(j.text?('อ่านได้ '+j.text.split('\\n').length+' บรรทัด — ตรวจแล้วกดบันทึก. '):'')+(j.notes||[]).join(' | ');
  }catch(e){m.textContent='อ่านไฟล์ไม่สำเร็จ';}
}
</script>
"""


def import_widget(url):
    return _IMPORT_JS.replace("__URL__", url)


DEALER_DEFAULT_CUSTOMER = "ลูกค้าทั่วไป (ไม่ระบุชื่อ)"


def dealer_default_customer(c, me):
    """ลูกค้าตั้งต้นของเจ้ามือ สำหรับโพยที่คีย์โดยไม่เลือกชื่อ (สร้างอัตโนมัติครั้งแรก) — โพยเข้าสมุดเจ้ามือเหมือนลูกค้าทั่วไป"""
    c.execute("SELECT id, name FROM Customers WHERE owner_username=%s AND name=%s ORDER BY id LIMIT 1", (me["username"], DEALER_DEFAULT_CUSTOMER))
    r = c.fetchone()
    if r:
        return r
    c.execute("INSERT INTO Customers (name, owner_username) VALUES (%s,%s) RETURNING id", (DEALER_DEFAULT_CUSTOMER, me["username"]))
    return (c.fetchone()[0], DEALER_DEFAULT_CUSTOMER)


def dealer_keyin(c, me, form):
    """คีย์โพยให้ลูกค้าของเจ้ามือจากหน้าเจ้ามือ: op=draft (เข้าโพยร่าง) | bill (ออกบิลทันที) — ตรวจเลขอั้น/เพดาน/เครดิต/เวลาปิดรับเหมือนหน้าบันทึกโพย"""
    if not is_dealer(c, me["id"]):
        return False, "บัญชีนี้ไม่มีสิทธิ์เจ้ามือรายย่อย"
    camp, _cur, _o = _d_campaign(c, str(form.get("c", "")))
    if not camp:
        return False, "ไม่พบงวด"
    ok, reason = campaign_open(camp)
    if not ok:
        return False, reason
    cid = str(form.get("customer_id", "")).strip()
    if not cid:
        cust = dealer_default_customer(c, me)
    elif not cid.isdigit():
        return False, "ลูกค้าไม่ถูกต้อง"
    else:
        c.execute("SELECT id, name FROM Customers WHERE id=%s AND owner_username=%s", (int(cid), me["username"]))
        cust = c.fetchone()
        if not cust:
            return False, "ไม่พบลูกค้ารายนี้ในสายของคุณ"
    entries, errors = parse_quick(str(form.get("quick_text", ""))[:200000])
    if not entries:
        return False, " | ".join(errors[:5]) or "ไม่พบรายการที่อ่านได้ (รูปแบบ: เลข=บน*ล่าง เช่น 14,41=10*10)"
    if len(entries) > 2000:
        return False, "คีย์ได้ครั้งละไม่เกิน 2,000 รายการ"
    rates, _src = get_rates(c, str(cust[0]), camp["lotto_name"])
    if not rates:
        return False, "ไม่พบเรตของลูกค้ารายนี้"
    blocked = get_blocked_map_for(c, me["username"], camp["lotto_name"], camp["draw_date"])
    rows, rejected, invalid = make_draft_rows(rates, blocked, entries, me["username"], "Customer", cust[0], camp, 1_000_000)
    warn = ""
    if rejected:
        warn += " · เลขปิดรับไม่ได้บันทึก: " + ", ".join(dict.fromkeys(rejected))[:120]
    if invalid:
        warn += " · เลขไม่ถูกต้อง: " + ", ".join(dict.fromkeys(invalid))[:60]
    if errors:
        warn += " · " + errors[0][:80]
    if not rows:
        return False, "ไม่มีรายการที่บันทึกได้" + warn
    total_net = round(sum(r[8] for r in rows), 2)
    if str(form.get("op", "draft")) != "bill":
        c.executemany("INSERT INTO TempDraft (username, customer_id, customer_type, num, amt_teng, type, payout_rate, discount, net, status, lotto_name, draw_date) "
                      "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)", rows)
        return True, f"เพิ่มลงโพยร่างของ {cust[1]} (สมุดเจ้ามือ) แล้ว {len(rows)} รายการ (สุทธิ {total_net:,.2f}) — ไปออกบิลที่หน้าบันทึกโพย" + warn
    over = dealer_cap_check(c, me["username"], camp["lotto_name"], camp["draw_date"], [(None, r[3], r[5], r[4]) for r in rows])
    if over:
        return False, "เกินเพดานรับรายเลข ไม่ได้ออกบิล: " + " | ".join(over)[:300]
    bill_no = generate_bill_no(c, camp["lotto_name"], camp["draw_date"], "Customer", cust[0])
    acct = credit_account(c, "Customer", cust[0], me)
    if acct:
        ok_c, why = credit_charge(c, acct, total_net, bill_no, me["username"])
        if not ok_c:
            return False, why
    ts = get_thai_time().strftime("%d/%m/%Y %H:%M:%S")
    c.executemany("INSERT INTO Transactions (draw_date, timestamp, username, customer_id, customer_name, customer_type, bill_no, num, type, amount, status, discount, net, payout_rate, lotto_name) "
                  "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                  [(camp["draw_date"], ts, me["username"], cust[0], cust[1], "Customer", bill_no, r[3], r[5], r[4], r[9], r[7], r[8], r[6], camp["lotto_name"]) for r in rows])
    log_action(c, me, "bill_create", bill_no, f"คีย์ด่วนเจ้ามือ · {cust[1]} · {camp['lotto_name']} งวด {camp['draw_date']} · {len(rows)} รายการ", total_net)
    return True, f"บันทึกเข้าสมุดเจ้ามือแล้ว — บิล {bill_no} ({cust[1]}) {len(rows)} รายการ ยอดสุทธิ {total_net:,.2f} บาท · ดูบิลได้ที่การ์ด 'บิลล่าสุด' ด้านล่าง" + warn


def book_banner(c, me, t_type, t_id, dealer_url):
    """ป้ายบอกหน้าบันทึกโพยปกติว่า 'โพยนี้เข้าสมุดไหน' สำหรับผู้ใช้ที่เป็นเจ้ามือรายย่อย (บัญชีเดียวสองบทบาท) — ผู้ใช้ทั่วไปไม่เห็น"""
    if not me or not is_dealer(c, me["id"]):
        return ""
    link = f'<a class="btn btn-sm btn-outline-light ms-2" href="{html_escape(dealer_url)}">🎯 ไปคีย์/ดูสมุดเจ้ามือ</a>'
    if t_type == "Customer":
        c.execute("SELECT 1 FROM Customers WHERE id=%s AND owner_username=%s", (t_id, me["username"]))
        if c.fetchone():
            return ('<div class="alert alert-success fw-bold py-2 mb-2">🎯 โพยนี้เข้า <u>สมุดเจ้ามือรายย่อย</u> ของคุณ — นับในยอดรับ/ตัดส่งเจ้า' + link.replace("btn-outline-light", "btn-success") + '</div>')
    return ('<div class="alert alert-secondary fw-bold py-2 mb-2">📒 โพยนี้เป็นการขายตามระบบปกติ (สายงาน/ผู้ซื้อรายนี้) — <u>ไม่เข้า</u>สมุดเจ้ามือรายย่อย'
            + link.replace("btn-outline-light", "btn-dark") + '</div>')


def dealer_customers(c, dealer):
    c.execute("SELECT id, name FROM Customers WHERE owner_username=%s AND name<>%s ORDER BY name LIMIT 500", (dealer["username"], DEALER_DEFAULT_CUSTOMER))
    return [{"id": r[0], "name": r[1]} for r in c.fetchall()]


def dealer_cap_check(c, seller, lotto_name, draw_date, drafts):
    """เพดานรับรายเลขของเจ้ามือ: ยอดรวมทุกประเภทต่อเลข (บิลที่ออกแล้ว + โพยที่กำลังออกบิล) ต้องไม่เกินเพดาน
    drafts = แถว (id, num, type, amount, ...)  คืนรายการข้อความเลขที่เกิน (ว่าง = ผ่าน)"""
    c.execute("SELECT num, cap FROM DealerNumCaps WHERE dealer=%s AND lotto_name=%s AND draw_date=%s", (seller, lotto_name, draw_date))
    caps = {str(n): float(v) for n, v in c.fetchall()}
    if not caps:
        return []
    add = {}
    for d in drafts:
        n = str(d[1]).strip()
        if n in caps:
            add[n] = add.get(n, 0.0) + float(d[3] or 0)
    out = []
    for n, a in sorted(add.items()):
        c.execute("SELECT COALESCE(SUM(amount),0) FROM Transactions WHERE username=%s AND num=%s AND lotto_name=%s AND draw_date=%s "
                  "AND bill_no NOT IN (SELECT bill_no FROM DealerForwards WHERE dealer=%s)", (seller, n, lotto_name, draw_date, seller))
        used = float(c.fetchone()[0] or 0)
        if used + a > caps[n] + 1e-6:
            out.append(f"{n} (เพดาน {caps[n]:,.0f} · รับแล้ว {used:,.0f} · เหลือ {max(caps[n] - used, 0):,.0f})")
    return out


def dealer_block_apply(c, me, form):
    """เลขอั้นเฉพาะเจ้ามือ (มีผลกับลูกค้าของเจ้ามือที่คีย์โพยกับเจ้ามือคนนี้): op=add (status ปิดรับ/จ่ายครึ่ง) | del (num) | clear"""
    if not is_dealer(c, me["id"]):
        return False, "บัญชีนี้ไม่มีสิทธิ์เจ้ามือรายย่อย"
    camp, _cur, _o = _d_campaign(c, str(form.get("c", "")))
    if not camp:
        return False, "ไม่พบงวด"
    op, key = str(form.get("op", "add")), (me["username"], camp["lotto_name"], camp["draw_date"])
    if op == "clear":
        c.execute("DELETE FROM DealerBlocked WHERE dealer=%s AND lotto_name=%s AND draw_date=%s", key)
        return True, "ล้างเลขอั้นของคุณในงวดนี้แล้ว"
    if op == "del":
        c.execute("DELETE FROM DealerBlocked WHERE dealer=%s AND lotto_name=%s AND draw_date=%s AND num=%s", key + (str(form.get("num", "")),))
        return True, "ลบเลขอั้นแล้ว"
    if op == "capdel":
        c.execute("DELETE FROM DealerNumCaps WHERE dealer=%s AND lotto_name=%s AND draw_date=%s AND num=%s", key + (str(form.get("num", "")),))
        return True, "ลบเพดานรายเลขแล้ว"
    if op == "capadd":
        nums = [n for n in re.split(r"[,\s;]+", str(form.get("nums", ""))) if n]
        cap = _f(form.get("cap"))
        if not nums or any(not re.fullmatch(r"\d{1,3}", n) for n in nums) or cap is None:
            return False, "กรุณาใส่เลข (1-3 หลัก) และยอดเพดาน"
        for n in dict.fromkeys(nums[:500]):
            c.execute("UPDATE DealerNumCaps SET cap=%s WHERE dealer=%s AND lotto_name=%s AND draw_date=%s AND num=%s", (cap,) + key + (n,))
            if not c.rowcount:
                c.execute("INSERT INTO DealerNumCaps (dealer, lotto_name, draw_date, num, cap) VALUES (%s,%s,%s,%s,%s)", key + (n, cap))
        return True, f"ตั้งเพดานรับ {cap:,.0f} บาท/เลข ให้ {len(set(nums))} เลขแล้ว (นับรวมทุกประเภท ตอนออกบิล)"
    status = str(form.get("status", ""))
    if status not in ("ปิดรับ", "จ่ายครึ่ง"):
        return False, "สถานะไม่ถูกต้อง"
    nums = [n for n in re.split(r"[,\s;]+", str(form.get("nums", ""))) if n]
    bad = [n for n in nums if not re.fullmatch(r"\d{1,3}", n)]
    if not nums or bad:
        return False, "เลขไม่ถูกต้อง: " + ", ".join(bad[:5]) if bad else "กรุณาใส่เลข (1-3 หลัก คั่นด้วยเว้นวรรคหรือ ,)"
    for n in dict.fromkeys(nums[:500]):
        c.execute("UPDATE DealerBlocked SET status=%s WHERE dealer=%s AND lotto_name=%s AND draw_date=%s AND num=%s", (status,) + key + (n,))
        if not c.rowcount:
            c.execute("INSERT INTO DealerBlocked (dealer, lotto_name, draw_date, num, status) VALUES (%s,%s,%s,%s,%s)", key + (n, status))
    return True, f"บันทึกเลข{status} {len(set(nums))} ตัวแล้ว (มีผลกับโพยที่คีย์หลังจากนี้ — เลขปิดรับตรวจซ้ำตอนออกบิลด้วย)"


def dealer_caps_list(c, dealer, camp):
    c.execute("SELECT num, cap FROM DealerNumCaps WHERE dealer=%s AND lotto_name=%s AND draw_date=%s ORDER BY num", (dealer["username"], camp["lotto_name"], camp["draw_date"]))
    caps = [(r[0], float(r[1])) for r in c.fetchall()]
    out = []
    for n, cap in caps:
        c.execute("SELECT COALESCE(SUM(amount),0) FROM Transactions WHERE username=%s AND num=%s AND lotto_name=%s AND draw_date=%s "
                  "AND bill_no NOT IN (SELECT bill_no FROM DealerForwards WHERE dealer=%s)", (dealer["username"], n, camp["lotto_name"], camp["draw_date"], dealer["username"]))
        out.append({"num": n, "cap": cap, "used": float(c.fetchone()[0] or 0)})
    return out


def dealer_blocks_list(c, dealer, camp):
    c.execute("SELECT num, status FROM DealerBlocked WHERE dealer=%s AND lotto_name=%s AND draw_date=%s ORDER BY status, num", (dealer["username"], camp["lotto_name"], camp["draw_date"]))
    return [{"num": r[0], "status": r[1]} for r in c.fetchall()]


def render_dealer_blocks_print(c, me, q):
    """ตารางเลขอั้น/จ่ายครึ่ง สำหรับพิมพ์หรือบันทึกเป็นภาพส่งให้ลูกค้า"""
    dealer = dealer_can_view(c, me, q.get("d") or me["username"])
    camp, _cur, _o = _d_campaign(c, q.get("c", ""))
    if not dealer or not camp or not is_dealer(c, dealer["id"]):
        return "<meta charset='utf-8'><p>ไม่พบข้อมูล หรือไม่มีสิทธิ์</p>"
    allb = get_blocked_map_for(c, dealer["username"], camp["lotto_name"], camp["draw_date"])
    closed = sorted(n for n, st in allb.items() if st == "ปิดรับ")
    half = sorted(n for n, st in allb.items() if st == "จ่ายครึ่ง")
    caps = dealer_caps_list(c, dealer, camp)
    html = """<!doctype html><meta charset="utf-8"><title>ตารางเลขอั้น</title>
<style>body{font-family:Loma,Tahoma,sans-serif;margin:24px;max-width:720px}h2{margin:0}.b{display:inline-block;min-width:44px;text-align:center;margin:3px;padding:4px 8px;border-radius:6px;font-weight:bold}
.c{background:#dc3545;color:#fff}.h{background:#ffc107}@media print{button{display:none}}</style>
<button onclick="print()">🖨️ พิมพ์</button><h2>{{ camp }}</h2><div>เจ้ามือ: {{ dealer }} · {{ now }}</div>
<h3>🚫 เลขปิดรับ ({{ closed|length }})</h3>{% for n in closed %}<span class="b c">{{ n }}</span>{% else %}<div>ไม่มี</div>{% endfor %}
<h3>½ เลขจ่ายครึ่ง ({{ half|length }})</h3>{% for n in half %}<span class="b h">{{ n }}</span>{% else %}<div>ไม่มี</div>{% endfor %}
<h3>🔢 เลขรับจำกัดยอด ({{ caps|length }})</h3>{% for x in caps %}<span class="b" style="background:#0d6efd;color:#fff">{{ x.num }} ≤ {{ "{:,.0f}".format(x.cap) }}</span>{% else %}<div>ไม่มี</div>{% endfor %}"""
    return _Jinja(html, autoescape=True).render(camp=f"{camp['lotto_name']} งวด {camp['draw_date']}", dealer=dealer["username"], closed=closed, half=half, caps=caps,
                                                 now=get_thai_time().strftime("%d/%m/%Y %H:%M"))
