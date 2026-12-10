"""Water bottle supply: customer -> order -> block vendor -> delivery, with admin oversight."""
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from functools import wraps

import click
import csv
import io
from xml.sax.saxutils import escape as xml_escape
from flask import (Flask, Response, abort, flash, g, redirect, render_template,
                   render_template_string, request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("DB_PATH", os.path.join(BASE_DIR, "database.db"))

# Use Indian time for SQLite's 'localtime' (dashboard "today", charts). Timestamps stay stored in UTC.
os.environ["TZ"] = "Asia/Kolkata"
if hasattr(time, "tzset"):          # not available on Windows, which already uses your PC's time
    time.tzset()
IST = timezone(timedelta(hours=5, minutes=30))

MAX_ADMINS = 3                          # 1 owner + 2 more
MAX_QTY_PER_ORDER = 20
MAX_OPEN_ORDERS_PER_CUSTOMER = 3
DEFAULT_BLOCKS = ["A", "B", "C", "D", "E"]   # change to your colony's blocks
SITE_URL = os.environ.get("SITE_URL", "")                      # e.g. https://www.yourwater.in  (set this in production)
GOOGLE_SITE_VERIFICATION = os.environ.get("GOOGLE_SITE_VERIFICATION", "")   # code from Google Search Console
COLONY_NAME = os.environ.get("COLONY_NAME") or "Khajoori"     # the only area we deliver to; shown on the website
CONTACT_PHONE = os.environ.get("CONTACT_PHONE", "")   # shown in the website footer; leave empty to hide
CONTACT_EMAIL = os.environ.get("CONTACT_EMAIL", "")
LOCK_AFTER, LOCK_SECONDS = 5, 300       # login lockout

VENDOR_NEXT = {                         # statuses a vendor may move an order to
    "Assigned": ["Out For Delivery", "Cancelled"],
    "Out For Delivery": ["Delivered", "Cancelled"],
}
STATUSES = ["Pending", "Assigned", "Out For Delivery", "Delivered", "Cancelled"]
OPEN = ("Pending", "Assigned", "Out For Delivery")

app = Flask(__name__)


def _secret_key():
    key = os.environ.get("SECRET_KEY")
    if key:
        return key
    path = os.path.join(BASE_DIR, ".secret_key")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
        os.chmod(path, 0o600)
    with open(path) as f:
        return f.read().strip()


app.config.update(
    SECRET_KEY=_secret_key(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("HTTPS") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=16 * 1024,
)


# ---------------------------------------------------------------- database --
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        g.db.execute("PRAGMA journal_mode=WAL")
    return g.db


@app.teardown_appcontext
def close_db(_):
    db = g.pop("db", None)
    if db:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS admins(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            is_owner INTEGER NOT NULL DEFAULT 0,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS vendors(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            phone TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Active',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS blocks(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            vendor_id INTEGER REFERENCES vendors(id)
        );
        CREATE TABLE IF NOT EXISTS customers(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            mobile TEXT NOT NULL UNIQUE,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        -- Address is copied onto each order, so vendors never need to touch the customers table.
        CREATE TABLE IF NOT EXISTS orders(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            customer_id INTEGER NOT NULL REFERENCES customers(id),
            vendor_id INTEGER REFERENCES vendors(id),
            block TEXT NOT NULL,
            street_no TEXT NOT NULL,
            house_no TEXT NOT NULL,
            quantity INTEGER NOT NULL,
            message TEXT,
            status TEXT NOT NULL DEFAULT 'Pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            delivered_at TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS feedback(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL,
            rating INTEGER,
            message TEXT NOT NULL,
            name TEXT,
            mobile TEXT,
            is_read INTEGER NOT NULL DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS ix_orders_vendor ON orders(vendor_id, status);
    """)
    if not db.execute("SELECT 1 FROM blocks LIMIT 1").fetchone():     # first run only
        db.executemany("INSERT INTO blocks(name) VALUES (?)", [(b,) for b in DEFAULT_BLOCKS])
    db.commit()
    db.close()


init_db()


# ---------------------------------------------------------------- security --
@app.before_request
def csrf_protect():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST":
        if not secrets.compare_digest(request.form.get("csrf_token", ""), session["csrf"]):
            abort(400, "Security token missing or expired. Please reload the page.")


@app.template_filter("ist")
def to_ist(value, fmt="%d %b, %I:%M %p"):
    """{{ order.created_at|ist }} -> '08 Nov, 03:45 PM' (stored UTC -> Indian time)."""
    if not value:
        return ""
    try:
        dt = datetime.strptime(value, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return value
    return dt.astimezone(IST).strftime(fmt)


@app.context_processor
def helpers():
    ctx = {"csrf_token": lambda: session.get("csrf", "")}
    if session.get("role") == "admin":
        ctx["unread_feedback"] = get_db().execute(
            "SELECT COUNT(*) FROM feedback WHERE is_read=0").fetchone()[0]
    return ctx


@app.after_request
def headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    if request.path.startswith(NOINDEX_PATHS):
        resp.headers["X-Robots-Tag"] = "noindex, nofollow"
    if session.get("role"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


_FAILS = {}  # in-memory login attempt counter (resets on restart)


def _account_active(role):
    """Disabled accounts, or accounts whose password changed since login, lose access at once."""
    if "user_id" not in session:
        return False
    table, cond = ("admins", "is_active=1") if role == "admin" else ("vendors", "status='Active'")
    row = get_db().execute(f"SELECT password_hash FROM {table} WHERE id=? AND {cond}",
                           (session["user_id"],)).fetchone()
    return row is not None and row["password_hash"][-16:] == session.get("pwv")


def login_required(role):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if session.get("role") != role or not _account_active(role):
                session.clear()
                flash("Please log in to continue.", "danger")
                return redirect(url_for(f"{role}_login"))
            return fn(*a, **kw)
        return wrapper
    return deco


def owner_required(fn):
    @wraps(fn)
    @login_required("admin")
    def wrapper(*a, **kw):
        if not session.get("is_owner"):
            abort(403)
        return fn(*a, **kw)
    return wrapper


LOGIN_HTML = """<!doctype html><meta name=viewport content="width=device-width,initial-scale=1"><meta name=robots content="noindex,nofollow"><link rel=icon href="{{ url_for('static', filename='favicon.ico') }}" sizes=48x48>
<title>{{ role|capitalize }} Login</title>
<body style="font-family:system-ui;max-width:360px;margin:12vh auto;padding:0 16px">
<h2>{{ role|capitalize }} Login</h2>
{% for c, m in get_flashed_messages(with_categories=true) %}<p style="color:#b91c1c">{{ m }}</p>{% endfor %}
<form method=post>
<input type=hidden name=csrf_token value="{{ csrf_token() }}">
<p><input name=username placeholder="{{ 'Username' if role == 'admin' else 'Mobile number' }}" required autofocus style="width:100%;padding:10px"></p>
<p><input name=password type=password placeholder=Password required style="width:100%;padding:10px"></p>
<button style="padding:10px 18px">Log in</button></form></body>"""


def do_login(role):
    if request.method == "GET":
        return render_template_string(LOGIN_HTML, role=role)

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    key = f"{request.remote_addr}|{username.lower()}"
    count, last = _FAILS.get(key, (0, 0))
    if count >= LOCK_AFTER:
        if time.time() - last < LOCK_SECONDS:
            flash("Too many failed attempts. Try again in a few minutes.", "danger")
            return render_template_string(LOGIN_HTML, role=role), 429
        _FAILS.pop(key, None)

    db = get_db()
    if role == "admin":
        row = db.execute("SELECT * FROM admins WHERE username=? AND is_active=1", (username,)).fetchone()
    else:
        row = db.execute("SELECT * FROM vendors WHERE phone=? AND status='Active'", (username,)).fetchone()

    if row and check_password_hash(row["password_hash"], password):
        _FAILS.pop(key, None)
        session.clear()
        session.permanent = True
        session.update(csrf=secrets.token_hex(16), role=role, user_id=row["id"],
                       pwv=row["password_hash"][-16:],
                       username=row["username"] if role == "admin" else row["name"],
                       is_owner=bool(row["is_owner"]) if role == "admin" else False)
        return redirect(url_for(f"{role}_dashboard"))

    _FAILS[key] = (count + 1, time.time())
    flash("Invalid username or password.", "danger")
    return render_template_string(LOGIN_HTML, role=role)


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    return do_login("admin")


@app.route("/vendor/login", methods=["GET", "POST"])
def vendor_login():
    return do_login("vendor")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect("/")


# ---------------------------------------------------------------- customer --
NAME_RE = re.compile(r"^[A-Za-z][A-Za-z .'-]{1,59}$")
PHONE_RE = re.compile(r"^[6-9]\d{9}$")
# pages that must never appear in Google
NOINDEX_PATHS = ("/admin", "/vendor", "/order", "/track", "/feedback", "/logout")
USER_RE = re.compile(r"^[A-Za-z0-9_.-]{3,30}$")
MONTH_RE = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
BLOCK_RE = re.compile(r"^[A-Z0-9]{1,10}$")
HOUSE_RE = re.compile(r"^[A-Za-z0-9 /-]{1,10}$")      # e.g. 12, 2nd Floor, 4B


def _remember_form(f):
    """Keep what the customer typed so a failed submit does not make them start over.
    Values are cut short so the session cookie always stays small."""
    qty = f.get("quantity", "")
    session["order_form"] = {
        "fullName": f.get("fullName", "")[:60],
        "mobile": f.get("mobile", "")[:12],
        "block": f.get("block", "")[:10],
        "streetNo": f.get("streetNo", "")[:6],
        "houseNo": f.get("houseNo", "")[:12],
        "quantity": qty if qty.isascii() and qty.isdigit() and 1 <= int(qty) <= MAX_QTY_PER_ORDER else "2",
        "message": f.get("message", "")[:500],
    }


def _clean_mobile(raw):
    """'+91 98765 43210', '098765-43210' and '9876543210' all become '9876543210'."""
    digits = re.sub(r"\D", "", raw or "")
    if len(digits) == 12 and digits.startswith("91"):
        return digits[2:]
    if len(digits) == 11 and digits.startswith("0"):
        return digits[1:]
    return digits


TRACK_LIMIT, TRACK_WINDOW = 20, 600            # order lookups per visitor per 10 minutes
FEEDBACK_LIMIT, FEEDBACK_WINDOW = 5, 3600      # feedback messages per visitor per hour
_TRACKS, _FEEDBACKS = {}, {}                   # in memory, reset on restart


def _rate_ok(store, limit, window):
    """True if this visitor is still under the limit (and counts this try)."""
    now, ip = time.time(), request.remote_addr
    hits = [t for t in store.get(ip, []) if now - t < window]
    allowed = len(hits) < limit
    if allowed:
        hits.append(now)
    store[ip] = hits
    if len(store) > 5000:                      # keep memory small
        for k in [k for k, v in store.items() if not v or now - v[-1] > window]:
            store.pop(k, None)
    return allowed


def _site_url():
    """The public address of the site. Set SITE_URL in production so Google always sees the same one."""
    return (SITE_URL or request.url_root).rstrip("/")


@app.route("/robots.txt")
def robots():
    body = f"""User-agent: *
Allow: /
Disallow: /admin/
Disallow: /order
Disallow: /track
Disallow: /feedback
Disallow: /logout

Sitemap: {_site_url()}/sitemap.xml
"""
    return Response(body, mimetype="text/plain")


@app.route("/sitemap.xml")
def sitemap():
    xml = ('<?xml version="1.0" encoding="UTF-8"?>\n'
           '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
           f'  <url><loc>{xml_escape(_site_url())}/</loc></url>\n'
           '</urlset>\n')
    return Response(xml, mimetype="application/xml")


@app.route("/favicon.ico")
def favicon():
    return redirect(url_for("static", filename="favicon.ico"), code=301)


@app.route("/")
def home():
    db = get_db()
    blocks = [r["name"] for r in db.execute("SELECT name FROM blocks ORDER BY name")]

    track_mobile = session.pop("track_mobile", None)
    track_orders = None
    if track_mobile:
        # Only order number, bottles, status and times. No name, address, note or vendor.
        track_orders = [dict(r) for r in db.execute("""
            SELECT o.id, o.quantity, o.status, o.created_at, o.delivered_at
            FROM orders o JOIN customers c ON c.id=o.customer_id
            WHERE c.mobile=? ORDER BY o.id DESC LIMIT 5""", (track_mobile,))]

    # blocks that really have an active delivery person (shown in the footer)
    served_blocks = [r["name"] for r in db.execute(
        """SELECT b.name FROM blocks b JOIN vendors v ON v.id=b.vendor_id
           WHERE v.status='Active' ORDER BY b.name""")]

    site = _site_url()
    schema = {
        "@context": "https://schema.org",
        "@type": "LocalBusiness",
        "name": "AquaBlock",
        "description": f"Fresh 20 litre drinking water cans delivered to your door in {COLONY_NAME}. Pay cash on delivery.",
        "url": site + "/",
        "image": site + url_for("static", filename="images/hero.png"),
        "logo": site + url_for("static", filename="images/favicon-192.png"),
        "areaServed": {"@type": "Place", "name": COLONY_NAME},
        "paymentAccepted": "Cash",
    }
    if CONTACT_PHONE:
        schema["telephone"] = CONTACT_PHONE
    if CONTACT_EMAIL:
        schema["email"] = CONTACT_EMAIL

    return render_template(
        "index.html", blocks=blocks, form=session.pop("order_form", {}),
        site_url=site, og_image=site + url_for("static", filename="images/hero.png"),
        schema=schema, google_verification=GOOGLE_SITE_VERIFICATION,
        colony_name=COLONY_NAME, served_blocks=served_blocks, current_year=datetime.now(IST).year,
        contact_phone=CONTACT_PHONE, contact_email=CONTACT_EMAIL,
        track_orders=track_orders, track_last4=(track_mobile or "")[-4:],
        track_error=session.pop("track_error", None), track_value=session.pop("track_value", ""),
        fb_result=session.pop("feedback_result", None), fb_form=session.pop("feedback_form", {}),
        feedback_kinds=FEEDBACK_KINDS)


@app.route("/track", methods=["POST"])
def track_order():
    raw = request.form.get("mobile", "")
    mobile = _clean_mobile(raw)
    if not _rate_ok(_TRACKS, TRACK_LIMIT, TRACK_WINDOW):
        session["track_error"] = "Too many searches. Please try again in a few minutes."
    elif not PHONE_RE.match(mobile):
        session["track_error"] = "Enter the 10-digit mobile number you used while ordering."
        session["track_value"] = raw[:15]
    else:
        session["track_mobile"] = mobile
    return redirect("/")


FEEDBACK_KINDS = ["Suggestion", "Complaint", "Appreciation"]
FEEDBACK_THANKS = "Thank you! Your feedback has reached our team."


@app.route("/feedback", methods=["POST"])
def feedback():
    f = request.form
    if f.get("website"):                       # hidden field: only bots fill it, so pretend it worked
        session["feedback_result"] = {"ok": True, "text": FEEDBACK_THANKS}
        return redirect("/")

    kind = f.get("kind", "")
    rating_raw = f.get("rating", "")
    message = f.get("message", "").strip()
    name = f.get("name", "").strip()
    mobile = _clean_mobile(f.get("mobile", ""))

    errors = []
    if kind not in FEEDBACK_KINDS:
        errors.append("Please choose what your feedback is about.")
    if rating_raw and rating_raw not in ("1", "2", "3", "4", "5"):
        errors.append("Please choose a rating from 1 to 5 stars, or leave it empty.")
    if not 10 <= len(message) <= 1000:
        errors.append("Please write between 10 and 1000 characters.")
    if name and not NAME_RE.match(name):
        errors.append("Name should only contain letters and spaces.")
    if mobile and not PHONE_RE.match(mobile):
        errors.append("Enter a valid 10-digit mobile number, or leave it empty.")

    if not errors and not _rate_ok(_FEEDBACKS, FEEDBACK_LIMIT, FEEDBACK_WINDOW):
        errors.append("You have sent a lot of feedback recently. Please try again later.")

    if errors:
        session["feedback_form"] = {"kind": kind[:20], "rating": rating_raw[:1], "message": message[:1000],
                                    "name": name[:60], "mobile": f.get("mobile", "")[:15]}
        session["feedback_result"] = {"ok": False, "text": " ".join(errors)}
        return redirect("/")

    db = get_db()
    db.execute("INSERT INTO feedback(kind, rating, message, name, mobile) VALUES (?,?,?,?,?)",
               (kind, int(rating_raw) if rating_raw else None, message, name or None, mobile or None))
    db.commit()
    session["feedback_result"] = {"ok": True, "text": FEEDBACK_THANKS}
    return redirect("/")


@app.route("/order", methods=["POST"])
def order():
    db = get_db()
    f = request.form
    name, phone = f.get("fullName", "").strip(), f.get("mobile", "").strip()
    block, street = f.get("block", "").strip(), f.get("streetNo", "").strip()
    house, message = f.get("houseNo", "").strip(), f.get("message", "").strip()

    errors = []
    if not all([name, phone, block, street, house, f.get("quantity", "").strip()]):
        errors.append("All required fields must be filled.")
    if name and not NAME_RE.match(name):
        errors.append("Name should only contain letters and spaces.")
    if phone and not PHONE_RE.match(phone):
        errors.append("Enter a valid 10-digit Indian mobile number.")
    if block and not db.execute("SELECT 1 FROM blocks WHERE name=?", (block,)).fetchone():
        errors.append("Please choose a valid block.")
    if street and not (street.isdigit() and len(street) <= 4):
        errors.append("Street number must be numeric.")
    if house and not HOUSE_RE.match(house):
        errors.append("Enter a valid floor / house number.")
    qty = 0
    try:
        qty = int(f.get("quantity", "0"))
        if not 1 <= qty <= MAX_QTY_PER_ORDER:
            errors.append(f"Quantity must be between 1 and {MAX_QTY_PER_ORDER}.")
    except ValueError:
        errors.append("Quantity must be a number.")
    if message and not 10 <= len(message) <= 500:
        errors.append("Message must be between 10 and 500 characters.")

    if errors:
        _remember_form(f)
        flash(" ".join(errors), "danger")
        return redirect("/")

    try:
        cust = db.execute("SELECT id FROM customers WHERE mobile=?", (phone,)).fetchone()
        if cust:
            cid = cust["id"]
            open_count = db.execute(
                "SELECT COUNT(*) FROM orders WHERE customer_id=? AND status IN (?,?,?)",
                (cid, *OPEN)).fetchone()[0]
            if open_count >= MAX_OPEN_ORDERS_PER_CUSTOMER:
                _remember_form(f)
                flash("You already have pending orders. Please wait for delivery.", "danger")
                return redirect("/")
            db.execute("UPDATE customers SET full_name=? WHERE id=?", (name, cid))
        else:
            cid = db.execute("INSERT INTO customers(full_name, mobile) VALUES (?,?)",
                             (name, phone)).lastrowid

        vendor = db.execute("""SELECT v.id FROM blocks b JOIN vendors v ON v.id=b.vendor_id
                               WHERE b.name=? AND v.status='Active'""", (block,)).fetchone()
        vendor_id = vendor["id"] if vendor else None

        order_id = db.execute("""INSERT INTO orders(customer_id, vendor_id, block, street_no, house_no,
                                                    quantity, message, status)
                                 VALUES (?,?,?,?,?,?,?,?)""",
                              (cid, vendor_id, block, street, house, qty, message,
                               "Assigned" if vendor_id else "Pending")).lastrowid
        db.commit()
        session.pop("order_form", None)
        flash(f"Your water order #{order_id} has been submitted successfully. "
              "You can track it below with your mobile number.", "success")
    except sqlite3.Error:
        db.rollback()
        app.logger.exception("Order insert failed")
        _remember_form(f)
        flash("Something went wrong. Please try again.", "danger")
    return redirect("/")

@app.route("/terms")
def terms():
    return render_template("terms.html", colony_name=COLONY_NAME)

@app.route("/privacy")
def privacy():
    return render_template("privacy.html", colony_name=COLONY_NAME)

# ------------------------------------------------------------------ vendor --
# Vendors see name, address and delivery note, but never the customer's phone number.
PHONE_IN_TEXT = re.compile(r"\+?\d[\d\s-]{8,}\d")


@app.route("/vendor/dashboard")
@login_required("vendor")
def vendor_dashboard():
    db, vid = get_db(), session["user_id"]
    open_sql = "status IN ('Assigned','Out For Delivery')"

    def one(sql):
        return db.execute(sql, (vid,)).fetchone()[0]

    # open orders always; finished ones only for the last 7 days.
    # Open orders come first, sorted by block/street/house so the vendor can deliver in a sensible order.
    rows = db.execute("""
        SELECT o.id, c.full_name, o.block, o.street_no, o.house_no, o.quantity,
               o.message, o.status, o.created_at
        FROM orders o JOIN customers c ON c.id=o.customer_id
        WHERE o.vendor_id=?
          AND (o.status IN ('Assigned','Out For Delivery') OR o.created_at >= datetime('now','-7 day'))
        ORDER BY (o.status IN ('Delivered','Cancelled')),
                 CASE WHEN o.status IN ('Delivered','Cancelled') THEN -o.id END,
                 o.block, CAST(o.street_no AS INTEGER), o.house_no, o.id
        LIMIT 300""", (vid,)).fetchall()
    orders = []
    for r in rows:
        d = dict(r)
        # a customer may type their number into the note; hide it from the vendor
        d["message"] = PHONE_IN_TEXT.sub("[number hidden]", d["message"] or "")
        orders.append(d)

    plan = db.execute(f"""
        SELECT block, street_no, COUNT(*) AS orders, SUM(quantity) AS bottles
        FROM orders WHERE vendor_id=? AND {open_sql}
        GROUP BY block, street_no ORDER BY block, CAST(street_no AS INTEGER)""", (vid,)).fetchall()

    return render_template(
        "vendor-dashboard.html",
        new_orders=one("SELECT COUNT(*) FROM orders WHERE vendor_id=? AND status='Assigned'"),
        out_for_delivery=one("SELECT COUNT(*) FROM orders WHERE vendor_id=? AND status='Out For Delivery'"),
        delivered_today=one("SELECT COUNT(*) FROM orders WHERE vendor_id=? AND status='Delivered' "
                            "AND date(delivered_at,'localtime')=date('now','localtime')"),
        bottles_to_deliver=one(f"SELECT COALESCE(SUM(quantity),0) FROM orders WHERE vendor_id=? AND {open_sql}"),
        orders=orders, plan=plan,
    )


@app.route("/vendor/orders/<int:order_id>/status", methods=["POST"])
@login_required("vendor")
def vendor_update_status(order_id):
    new = request.form.get("status", "")
    db = get_db()
    row = db.execute("SELECT status FROM orders WHERE id=? AND vendor_id=?",
                     (order_id, session["user_id"])).fetchone()
    if not row:
        abort(404)
    if new not in VENDOR_NEXT.get(row["status"], []):
        flash(f"Cannot change order from {row['status']} to {new}.", "danger")
    else:
        set_status(db, order_id, new)
        db.commit()
        flash("Order status updated.", "success")
    return redirect(url_for("vendor_dashboard"))


def set_status(db, order_id, status):
    db.execute("""UPDATE orders SET status=?,
                  delivered_at = CASE WHEN ?='Delivered' THEN CURRENT_TIMESTAMP ELSE delivered_at END
                  WHERE id=?""", (status, status, order_id))


# ------------------------------------------------------------------- admin --
@app.route("/admin/dashboard")
@login_required("admin")
def admin_dashboard():
    db = get_db()

    def one(sql, *a):
        return db.execute(sql, a).fetchone()[0]

    recent = db.execute("""
        SELECT o.*, c.full_name, c.mobile, v.name AS vendor_name
        FROM orders o JOIN customers c ON c.id=o.customer_id
        LEFT JOIN vendors v ON v.id=o.vendor_id
        ORDER BY o.id DESC LIMIT 10""").fetchall()

    vendors = db.execute("""
        SELECT v.id, v.name, v.phone, v.status,
               (SELECT GROUP_CONCAT(name, ', ') FROM blocks WHERE vendor_id=v.id) AS blocks,
               (SELECT COUNT(*) FROM orders WHERE vendor_id=v.id) AS order_count
        FROM vendors v ORDER BY v.status='Active' DESC, order_count DESC LIMIT 5""").fetchall()

    blocks = db.execute("""
        SELECT b.name, b.vendor_id, v.name AS vendor_name, v.status AS vendor_status,
               (SELECT COUNT(*) FROM orders o WHERE o.block=b.name AND o.status='Pending') AS waiting
        FROM blocks b LEFT JOIN vendors v ON v.id=b.vendor_id ORDER BY b.name""").fetchall()
    vendor_options = db.execute("SELECT id, name FROM vendors WHERE status='Active' ORDER BY name").fetchall()

    days = [r[0] for r in db.execute(
        "WITH RECURSIVE d(n) AS (SELECT 6 UNION ALL SELECT n-1 FROM d WHERE n>0) "
        "SELECT date('now','localtime','-'||n||' day') FROM d")]
    pending, delivered = [], []
    for day in days:
        pending.append(one("SELECT COUNT(*) FROM orders WHERE date(created_at,'localtime')=? "
                           "AND status IN ('Pending','Assigned','Out For Delivery')", day))
        delivered.append(one("SELECT COUNT(*) FROM orders WHERE date(delivered_at,'localtime')=?", day))

    # growth: last 7 days vs the 7 days before
    this_week = one("SELECT COUNT(*) FROM orders WHERE date(created_at,'localtime') >= date('now','localtime','-6 day')")
    last_week = one("SELECT COUNT(*) FROM orders WHERE date(created_at,'localtime') "
                    "BETWEEN date('now','localtime','-13 day') AND date('now','localtime','-7 day')")
    growth = round((this_week - last_week) * 100 / last_week, 1) if last_week else None

    top_block = db.execute("SELECT block FROM orders GROUP BY block "
                           "ORDER BY COUNT(*) DESC, block LIMIT 1").fetchone()

    total_customers = one("SELECT COUNT(*) FROM customers")
    repeat_customers = one("SELECT COUNT(*) FROM (SELECT customer_id FROM orders "
                           "GROUP BY customer_id HAVING COUNT(*) >= 2)")

    return render_template(
        "admin-dashboard.html",
        total_orders=one("SELECT COUNT(*) FROM orders"),
        pending_orders=one("SELECT COUNT(*) FROM orders WHERE status='Pending'"),
        delivered_orders=one("SELECT COUNT(*) FROM orders WHERE status='Delivered'"),
        active_vendors=one("SELECT COUNT(*) FROM vendors WHERE status='Active'"),
        recent_orders=recent, vendors=vendors, blocks=blocks, vendor_options=vendor_options,
        chart_labels=[d[5:] for d in days], pending_chart=pending, delivered_chart=delivered,
        delivered_bottles=one("SELECT COALESCE(SUM(quantity),0) FROM orders WHERE status='Delivered'"),
        order_growth=growth,
        total_customers=total_customers,
        repeat_customers=repeat_customers,
        new_customers=total_customers - repeat_customers,
        repeat_percent=round(repeat_customers * 100 / total_customers) if total_customers else 0,
        top_block=top_block["block"] if top_block else None,
    )


@app.route("/admin/orders/<int:order_id>/assign", methods=["POST"])
@login_required("admin")
def admin_assign_order(order_id):
    """Change an order's vendor and/or status. An empty vendor field keeps the current vendor."""
    db = get_db()
    o = db.execute("SELECT status, vendor_id FROM orders WHERE id=?", (order_id,)).fetchone()
    if not o:
        abort(404)

    vendor_id = request.form.get("vendor_id", type=int)
    status = request.form.get("status") or o["status"]
    if status not in STATUSES:
        abort(400)

    if vendor_id is not None and not db.execute(
            "SELECT 1 FROM vendors WHERE id=? AND status='Active'", (vendor_id,)).fetchone():
        flash("Choose an active vendor.", "danger")
        return _after_order_update()

    final_vendor = vendor_id if vendor_id is not None else o["vendor_id"]
    if final_vendor and status == "Pending":
        status = "Assigned"                       # a vendor is set, so it is no longer waiting
    if status in ("Assigned", "Out For Delivery", "Delivered") and not final_vendor:
        flash("Select a vendor first.", "danger")
        return _after_order_update()

    db.execute("""UPDATE orders SET vendor_id=?, status=?,
                  delivered_at = CASE WHEN ?='Delivered'
                                      THEN COALESCE(delivered_at, CURRENT_TIMESTAMP) ELSE NULL END
                  WHERE id=?""", (final_vendor, status, status, order_id))
    db.commit()
    flash(f"Order #{order_id} updated.", "success")
    return _after_order_update()


def _after_order_update():
    """Return to the Orders page with the same filters, or to the dashboard."""
    if request.form.get("next") == "orders":
        return redirect(url_for("admin_orders",
                                status=request.form.get("f_status", ""),
                                block=request.form.get("f_block", ""),
                                q=request.form.get("f_q", ""),
                                vendor=request.form.get("f_vendor", type=int),
                                month=request.form.get("f_month", ""),
                                page=request.form.get("f_page", 1, type=int)))
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/orders")
@login_required("admin")
def admin_orders():
    db = get_db()
    status = request.args.get("status", "")
    block = request.args.get("block", "")
    q = request.args.get("q", "").strip()[:50]
    vendor = request.args.get("vendor", type=int)
    month = request.args.get("month", "")
    month = month if MONTH_RE.match(month) else ""    # delivery month, like 2026-11
    page = max(request.args.get("page", 1, type=int), 1)
    per_page = 25

    where, args = [], []
    if status in STATUSES:
        where.append("o.status=?")
        args.append(status)
    if block:
        where.append("o.block=?")
        args.append(block)
    if vendor:
        where.append("o.vendor_id=?")
        args.append(vendor)
    if month:
        where.append("strftime('%Y-%m', o.delivered_at, 'localtime')=?")
        args.append(month)
    if q.isdigit() and len(q) <= 5:                 # short number = order id
        where.append("o.id=?")
        args.append(int(q))
    elif q:                                         # otherwise customer name or mobile
        where.append("(c.full_name LIKE ? OR c.mobile LIKE ?)")
        args += [f"%{q}%", f"%{q}%"]
    clause = ("WHERE " + " AND ".join(where)) if where else ""

    base = f"""FROM orders o JOIN customers c ON c.id=o.customer_id
               LEFT JOIN vendors v ON v.id=o.vendor_id {clause}"""
    total, bottles = db.execute(f"SELECT COUNT(*), COALESCE(SUM(o.quantity), 0) {base}", args).fetchone()
    orders = db.execute(f"""SELECT o.*, c.full_name, c.mobile, v.name AS vendor_name {base}
                            ORDER BY o.id DESC LIMIT ? OFFSET ?""",
                        (*args, per_page, (page - 1) * per_page)).fetchall()

    return render_template(
        "admin-orders.html", orders=orders, statuses=STATUSES,
        blocks=[r["name"] for r in db.execute("SELECT name FROM blocks ORDER BY name")],
        vendors=db.execute("SELECT id, name FROM vendors WHERE status='Active' ORDER BY name").fetchall(),
        filter_vendors=db.execute("SELECT id, name FROM vendors ORDER BY name").fetchall(),
        status=status, block=block, q=q, vendor=vendor, month=month, page=page,
        has_next=page * per_page < total, total=total, bottles=bottles)


@app.route("/admin/customers")
@login_required("admin")
def admin_customers():
    db = get_db()
    q = request.args.get("q", "").strip()[:50]
    kind = request.args.get("type", "")
    block = request.args.get("block", "")
    page = max(request.args.get("page", 1, type=int), 1)
    per_page = 25

    where, args = [], []
    if q:
        where.append("(full_name LIKE ? OR mobile LIKE ?)")
        args += [f"%{q}%", f"%{q}%"]
    if kind == "repeat":
        where.append("order_count >= 2")
    elif kind == "new":
        where.append("order_count < 2")
    if block:
        where.append("block = ?")          # block of the customer's latest order
        args.append(block)
    clause = ("WHERE " + " AND ".join(where)) if where else ""

    # one row per customer; address and last order come from their latest order
    inner = """
        SELECT c.id, c.full_name, c.mobile, c.created_at,
               COUNT(o.id) AS order_count,
               COALESCE(SUM(CASE WHEN o.status != 'Cancelled' THEN o.quantity END), 0) AS bottles,
               MAX(o.created_at) AS last_order_at,
               (SELECT block     FROM orders WHERE customer_id=c.id ORDER BY id DESC LIMIT 1) AS block,
               (SELECT street_no FROM orders WHERE customer_id=c.id ORDER BY id DESC LIMIT 1) AS street_no,
               (SELECT house_no  FROM orders WHERE customer_id=c.id ORDER BY id DESC LIMIT 1) AS house_no
        FROM customers c LEFT JOIN orders o ON o.customer_id=c.id
        GROUP BY c.id"""

    total = db.execute(f"SELECT COUNT(*) FROM ({inner}) t {clause}", args).fetchone()[0]
    customers = db.execute(
        f"""SELECT * FROM ({inner}) t {clause}
            ORDER BY COALESCE(last_order_at, created_at) DESC, id DESC LIMIT ? OFFSET ?""",
        (*args, per_page, (page - 1) * per_page)).fetchall()

    def one(sql):
        return db.execute(sql).fetchone()[0]

    total_customers = one("SELECT COUNT(*) FROM customers")
    repeat = one("SELECT COUNT(*) FROM (SELECT customer_id FROM orders GROUP BY customer_id HAVING COUNT(*) >= 2)")
    joined_week = one("SELECT COUNT(*) FROM customers WHERE date(created_at,'localtime') >= date('now','localtime','-6 day')")

    return render_template(
        "admin-customers.html", customers=customers,
        blocks=[r["name"] for r in db.execute("SELECT name FROM blocks ORDER BY name")],
        q=q, kind=kind, block=block, page=page, has_next=page * per_page < total, total=total,
        total_customers=total_customers, repeat_customers=repeat,
        new_customers=total_customers - repeat, joined_week=joined_week)


@app.route("/admin/feedback")
@login_required("admin")
def admin_feedback():
    db = get_db()
    status = request.args.get("status", "")
    kind = request.args.get("kind", "")
    page = max(request.args.get("page", 1, type=int), 1)
    per_page = 25

    where, args = [], []
    if status == "new":
        where.append("is_read=0")
    elif status == "read":
        where.append("is_read=1")
    if kind in FEEDBACK_KINDS:
        where.append("kind=?")
        args.append(kind)
    clause = ("WHERE " + " AND ".join(where)) if where else ""

    total = db.execute(f"SELECT COUNT(*) FROM feedback {clause}", args).fetchone()[0]
    items = db.execute(f"SELECT * FROM feedback {clause} ORDER BY id DESC LIMIT ? OFFSET ?",
                       (*args, per_page, (page - 1) * per_page)).fetchall()
    return render_template("admin-feedback.html", items=items, kinds=FEEDBACK_KINDS, status=status,
                           kind=kind, page=page, has_next=page * per_page < total, total=total)


def _back_to_feedback():
    return redirect(url_for("admin_feedback", status=request.form.get("f_status", ""),
                            kind=request.form.get("f_kind", ""), page=request.form.get("f_page", 1, type=int)))


@app.route("/admin/feedback/<int:fid>/read", methods=["POST"])
@login_required("admin")
def admin_feedback_read(fid):
    db = get_db()
    if not db.execute("UPDATE feedback SET is_read = 1 - is_read WHERE id=?", (fid,)).rowcount:
        abort(404)
    db.commit()
    return _back_to_feedback()


@app.route("/admin/feedback/<int:fid>/delete", methods=["POST"])
@login_required("admin")
def admin_feedback_delete(fid):
    db = get_db()
    if not db.execute("DELETE FROM feedback WHERE id=?", (fid,)).rowcount:
        abort(404)
    db.commit()
    flash("Feedback deleted.", "success")
    return _back_to_feedback()


def _report_data(db, year, metric):
    """Delivered orders (or bottles) per vendor per month of one year, by delivery date in Indian time."""
    value = "SUM(o.quantity)" if metric == "bottles" else "COUNT(*)"
    rows = db.execute(f"""
        SELECT o.vendor_id, CAST(strftime('%m', o.delivered_at, 'localtime') AS INTEGER) AS m, {value} AS n
        FROM orders o
        WHERE o.status='Delivered' AND o.vendor_id IS NOT NULL
          AND strftime('%Y', o.delivered_at, 'localtime') = ?
        GROUP BY o.vendor_id, m""", (str(year),)).fetchall()

    vendors = db.execute("SELECT id, name, status FROM vendors ORDER BY name").fetchall()
    months = {v["id"]: [0] * 12 for v in vendors}
    for r in rows:
        months[r["vendor_id"]][r["m"] - 1] = r["n"]

    # active vendors always; inactive ones only if they delivered something that year
    report = [{"id": v["id"], "name": v["name"], "status": v["status"],
               "months": months[v["id"]], "total": sum(months[v["id"]])}
              for v in vendors if v["status"] == "Active" or sum(months[v["id"]])]
    month_totals = [sum(r["months"][i] for r in report) for i in range(12)]
    return report, month_totals, sum(month_totals)


def _report_params(db):
    metric = "bottles" if request.args.get("metric") == "bottles" else "orders"
    this_year = int(db.execute("SELECT strftime('%Y','now','localtime')").fetchone()[0])
    years = {this_year} | {int(r[0]) for r in db.execute(
        "SELECT DISTINCT strftime('%Y', delivered_at, 'localtime') FROM orders WHERE delivered_at IS NOT NULL")}
    year = request.args.get("year", this_year, type=int)
    return (year if year in years else this_year), metric, sorted(years, reverse=True)


@app.route("/admin/reports")
@login_required("admin")
def admin_reports():
    db = get_db()
    year, metric, years = _report_params(db)
    report, month_totals, grand = _report_data(db, year, metric)
    orders_total, bottles_total = db.execute(
        """SELECT COUNT(*), COALESCE(SUM(quantity), 0) FROM orders
           WHERE status='Delivered' AND strftime('%Y', delivered_at, 'localtime') = ?""", (str(year),)).fetchone()
    top = max(report, key=lambda r: r["total"], default=None)
    best = max(range(12), key=lambda i: month_totals[i]) if grand else None
    return render_template(
        "admin-reports.html", year=year, years=years, metric=metric, months=MONTHS,
        report=report, month_totals=month_totals, grand=grand,
        orders_total=orders_total, bottles_total=bottles_total,
        top_vendor=top["name"] if top and top["total"] else None,
        best_month=MONTHS[best] if best is not None else None)


@app.route("/admin/reports/export")
@login_required("admin")
def admin_reports_export():
    db = get_db()
    year, metric, _ = _report_params(db)
    report, month_totals, grand = _report_data(db, year, metric)
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Vendor", *MONTHS, "Total"])
    for r in report:
        w.writerow([r["name"], *r["months"], r["total"]])
    w.writerow(["Total", *month_totals, grand])
    resp = Response(out.getvalue(), mimetype="text/csv")
    resp.headers["Content-Disposition"] = f"attachment; filename=vendor-{metric}-delivered-{year}.csv"
    return resp


@app.route("/admin/vendors")
@login_required("admin")
def admin_vendors():
    vendors = get_db().execute("""
        SELECT v.id, v.name, v.phone, v.status,
               (SELECT GROUP_CONCAT(name, ', ') FROM blocks WHERE vendor_id=v.id) AS blocks,
               (SELECT COUNT(*) FROM orders WHERE vendor_id=v.id) AS order_count
        FROM vendors v ORDER BY v.id DESC""").fetchall()
    return render_template("admin-vendors.html", vendors=vendors)


@app.route("/admin/vendors/add", methods=["POST"])
@login_required("admin")
def admin_add_vendor():
    name = request.form.get("name", "").strip()
    phone = request.form.get("phone", "").strip()
    if not NAME_RE.match(name) or not PHONE_RE.match(phone):
        flash("Enter a valid vendor name and 10-digit mobile number.", "danger")
        return redirect(url_for("admin_vendors"))

    temp_pw = secrets.token_urlsafe(6)
    db = get_db()
    try:
        db.execute("INSERT INTO vendors(name, phone, password_hash) VALUES (?,?,?)",
                   (name, phone, generate_password_hash(temp_pw)))
        db.commit()
        flash(f"Vendor added. Login: {phone} / Password: {temp_pw} (shown once). "
              "Now assign blocks in Block Management.", "success")
    except sqlite3.IntegrityError:
        flash("A vendor with this mobile number already exists.", "danger")
    return redirect(url_for("admin_vendors"))


def _vendor_or_404(db, vid):
    v = db.execute("SELECT * FROM vendors WHERE id=?", (vid,)).fetchone()
    if not v:
        abort(404)
    return v


@app.route("/admin/blocks")
@login_required("admin")
def admin_blocks():
    db = get_db()
    blocks = db.execute("""
        SELECT b.name, b.vendor_id, v.name AS vendor_name, v.status AS vendor_status,
               (SELECT COUNT(*) FROM orders o WHERE o.block=b.name) AS order_count,
               (SELECT COUNT(*) FROM orders o WHERE o.block=b.name AND o.status='Pending') AS waiting
        FROM blocks b LEFT JOIN vendors v ON v.id=b.vendor_id ORDER BY b.name""").fetchall()
    vendors = db.execute("SELECT id, name FROM vendors WHERE status='Active' ORDER BY name").fetchall()
    return render_template("admin-blocks.html", blocks=blocks, vendors=vendors)


@app.route("/admin/blocks/add", methods=["POST"])
@login_required("admin")
def admin_add_block():
    db = get_db()
    name = request.form.get("name", "").strip().upper()
    vendor_id = request.form.get("vendor_id", type=int)

    if not BLOCK_RE.match(name):
        flash("Block name: 1-10 letters or numbers, for example E or B2.", "danger")
    elif vendor_id is not None and not db.execute(
            "SELECT 1 FROM vendors WHERE id=? AND status='Active'", (vendor_id,)).fetchone():
        flash("Choose an active vendor.", "danger")
    else:
        try:
            db.execute("INSERT INTO blocks(name, vendor_id) VALUES (?,?)", (name, vendor_id))
            db.commit()
            flash(f"Block {name} added. Customers can now choose it in the order form.", "success")
        except sqlite3.IntegrityError:
            flash(f"Block {name} already exists.", "danger")
    return redirect(url_for("admin_blocks"))


@app.route("/admin/blocks/<name>/delete", methods=["POST"])
@login_required("admin")
def admin_delete_block(name):
    """Only a block that never received an order can be deleted (old orders keep their block name)."""
    db = get_db()
    if not db.execute("SELECT 1 FROM blocks WHERE name=?", (name,)).fetchone():
        abort(404)
    if db.execute("SELECT 1 FROM orders WHERE block=? LIMIT 1", (name,)).fetchone():
        flash(f"Block {name} has orders, so it cannot be deleted. Remove its vendor instead.", "danger")
    else:
        db.execute("DELETE FROM blocks WHERE name=?", (name,))
        db.commit()
        flash(f"Block {name} deleted.", "success")
    return redirect(url_for("admin_blocks"))


def _back_to(default_endpoint):
    """Return to the page the form came from (whitelisted, so no open redirect)."""
    return redirect(url_for("admin_dashboard" if request.form.get("next") == "dashboard" else default_endpoint))


@app.route("/admin/blocks/<name>/vendor", methods=["POST"])
@login_required("admin")
def admin_set_block_vendor(name):
    """Set (or clear, when vendor_id is empty) the vendor who serves one block."""
    db = get_db()
    if not db.execute("SELECT 1 FROM blocks WHERE name=?", (name,)).fetchone():
        abort(404)

    vendor_id = request.form.get("vendor_id", type=int)
    moved = 0
    if vendor_id is not None:
        if not db.execute("SELECT 1 FROM vendors WHERE id=? AND status='Active'", (vendor_id,)).fetchone():
            flash("Choose an active vendor.", "danger")
            return _back_to("admin_blocks")
        # orders that were waiting for this block go to the new vendor right away
        moved = db.execute("""UPDATE orders SET vendor_id=?, status='Assigned'
                              WHERE block=? AND status='Pending' AND vendor_id IS NULL""",
                           (vendor_id, name)).rowcount
    db.execute("UPDATE blocks SET vendor_id=? WHERE name=?", (vendor_id, name))
    db.commit()
    flash(f"Block {name} updated." + (f" {moved} waiting order(s) assigned." if moved else ""), "success")
    return _back_to("admin_blocks")


@app.route("/admin/vendors/<int:vid>/toggle", methods=["POST"])
@login_required("admin")
def admin_toggle_vendor(vid):
    db = get_db()
    v = _vendor_or_404(db, vid)
    if v["status"] == "Active":
        db.execute("UPDATE vendors SET status='Inactive' WHERE id=?", (vid,))
        # orders not yet started go back to the admin, so nothing is stuck with a blocked vendor
        freed = db.execute("""UPDATE orders SET vendor_id=NULL, status='Pending'
                              WHERE vendor_id=? AND status='Assigned'""", (vid,)).rowcount
        msg = f"{v['name']} is now Inactive."
        if freed:
            msg += f" {freed} order(s) moved back to Pending. Please assign them to another vendor."
    else:
        db.execute("UPDATE vendors SET status='Active' WHERE id=?", (vid,))
        # orders that waited on this vendor's blocks go to them again
        back = db.execute("""UPDATE orders SET vendor_id=?, status='Assigned'
                             WHERE status='Pending' AND vendor_id IS NULL
                               AND block IN (SELECT name FROM blocks WHERE vendor_id=?)""",
                          (vid, vid)).rowcount
        msg = f"{v['name']} is now Active."
        if back:
            msg += f" {back} waiting order(s) assigned."
    db.commit()
    flash(msg, "success")
    return redirect(url_for("admin_vendors"))


@app.route("/admin/vendors/<int:vid>/reset-password", methods=["POST"])
@login_required("admin")
def admin_reset_vendor_password(vid):
    db = get_db()
    v = _vendor_or_404(db, vid)
    temp_pw = secrets.token_urlsafe(6)
    db.execute("UPDATE vendors SET password_hash=? WHERE id=?", (generate_password_hash(temp_pw), vid))
    db.commit()
    flash(f"New password for {v['name']} ({v['phone']}): {temp_pw} (shown once)", "success")
    return redirect(url_for("admin_vendors"))


# Managing admins: owner only, capped at MAX_ADMINS active admins
@app.route("/admin/admins")
@owner_required
def admin_list():
    rows = get_db().execute(
        "SELECT id, username, is_owner, is_active FROM admins ORDER BY is_owner DESC, id").fetchall()
    return render_template("admin-admins.html", admins=rows, max_admins=MAX_ADMINS,
                           active_count=sum(1 for r in rows if r["is_active"]))


def _active_admins(db):
    return db.execute("SELECT COUNT(*) FROM admins WHERE is_active=1").fetchone()[0]


@app.route("/admin/admins/add", methods=["POST"])
@owner_required
def admin_add():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    db = get_db()
    if not USER_RE.match(username):
        flash("Username: 3-30 letters, numbers, . _ -", "danger")
    elif len(password) < 10:
        flash("Password must be at least 10 characters.", "danger")
    elif _active_admins(db) >= MAX_ADMINS:
        flash(f"Maximum of {MAX_ADMINS} admins reached.", "danger")
    else:
        try:
            db.execute("INSERT INTO admins(username, password_hash) VALUES (?,?)",
                       (username, generate_password_hash(password)))
            db.commit()
            flash(f"Admin {username} added.", "success")
        except sqlite3.IntegrityError:
            flash("That username is taken.", "danger")
    return redirect(url_for("admin_list"))


@app.route("/admin/admins/<int:aid>/toggle", methods=["POST"])
@owner_required
def admin_toggle(aid):
    db = get_db()
    a = db.execute("SELECT username, is_owner, is_active FROM admins WHERE id=?", (aid,)).fetchone()
    if not a:
        abort(404)
    if a["is_owner"]:
        flash("The owner account cannot be disabled.", "danger")
    elif not a["is_active"] and _active_admins(db) >= MAX_ADMINS:
        flash(f"Maximum of {MAX_ADMINS} active admins reached. Disable another admin first.", "danger")
    else:
        db.execute("UPDATE admins SET is_active = 1 - is_active WHERE id=?", (aid,))
        db.commit()
        flash(f"{a['username']} is now {'Inactive' if a['is_active'] else 'Active'}.", "success")
    return redirect(url_for("admin_list"))


@app.route("/admin/change-password", methods=["GET", "POST"])
@login_required("admin")
def admin_change_password():
    if request.method == "GET":
        return render_template("admin-password.html")

    db = get_db()
    key = f"chpw|{session['user_id']}"
    count, last = _FAILS.get(key, (0, 0))
    if count >= LOCK_AFTER:
        if time.time() - last < LOCK_SECONDS:
            flash("Too many wrong attempts. Try again in a few minutes.", "danger")
            return render_template("admin-password.html"), 429
        _FAILS.pop(key, None)

    row = db.execute("SELECT password_hash FROM admins WHERE id=?", (session["user_id"],)).fetchone()
    current = request.form.get("current_password", "")
    new = request.form.get("new_password", "")
    confirm = request.form.get("confirm_password", "")

    if not check_password_hash(row["password_hash"], current):
        _FAILS[key] = (count + 1, time.time())
        flash("Current password is wrong.", "danger")
    elif not 10 <= len(new) <= 128:
        flash("New password must be 10 to 128 characters.", "danger")
    elif new != confirm:
        flash("New password and confirmation do not match.", "danger")
    elif new == current:
        flash("New password must be different from the current one.", "danger")
    else:
        new_hash = generate_password_hash(new)
        db.execute("UPDATE admins SET password_hash=? WHERE id=?", (new_hash, session["user_id"]))
        db.commit()
        session["pwv"] = new_hash[-16:]            # this browser stays logged in, others are logged out
        _FAILS.pop(key, None)
        flash("Password changed. Other devices have been logged out.", "success")
        return redirect(url_for("admin_dashboard"))
    return render_template("admin-password.html")


@app.route("/admin/admins/<int:aid>/reset-password", methods=["POST"])
@owner_required
def admin_reset_admin_password(aid):
    db = get_db()
    a = db.execute("SELECT username, is_owner FROM admins WHERE id=?", (aid,)).fetchone()
    if not a:
        abort(404)
    if a["is_owner"]:
        flash("Use Change Password for your own account.", "danger")
    else:
        temp_pw = secrets.token_urlsafe(9)
        db.execute("UPDATE admins SET password_hash=? WHERE id=?", (generate_password_hash(temp_pw), aid))
        db.commit()
        flash(f"New password for {a['username']}: {temp_pw} (shown once, they are logged out now)", "success")
    return redirect(url_for("admin_list"))


@app.cli.command("reset-admin-password")
@click.option("--username", prompt=True)
@click.password_option()
def reset_admin_password(username, password):
    """Recovery if the owner forgets the password: flask --app app reset-admin-password"""
    if not 10 <= len(password) <= 128:
        return click.echo("Password must be 10 to 128 characters.")
    db = sqlite3.connect(DB_PATH)
    n = db.execute("UPDATE admins SET password_hash=? WHERE username=?",
                   (generate_password_hash(password), username)).rowcount
    db.commit()
    click.echo("Password updated." if n else "No admin with that username.")


@app.cli.command("create-owner")
@click.option("--username", prompt=True)
@click.password_option()
def create_owner(username, password):
    """First-time setup: flask --app app create-owner"""
    db = sqlite3.connect(DB_PATH)
    if db.execute("SELECT 1 FROM admins WHERE is_owner=1").fetchone():
        return click.echo("Owner already exists.")
    if len(password) < 10 or not USER_RE.match(username):
        return click.echo("Username: 3-30 chars. Password: at least 10 chars.")
    db.execute("INSERT INTO admins(username, password_hash, is_owner) VALUES (?,?,1)",
               (username, generate_password_hash(password)))
    db.commit()
    click.echo("Owner created.")


# ------------------------------------------------------------------ errors --
ERR_HTML = """<!doctype html><meta name=viewport content="width=device-width,initial-scale=1"><meta name=robots content="noindex"><link rel=icon href="{{ url_for('static', filename='favicon.ico') }}" sizes=48x48>
<body style="font-family:system-ui;text-align:center;margin-top:15vh">
<h1>{{ code }}</h1><p>{{ msg }}</p><a href="/">Go home</a></body>"""


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(500)
def error_page(e):
    code = getattr(e, "code", 500)
    if code == 500:
        app.logger.exception("Server error")
    msg = {403: "You are not allowed to view this page.", 404: "Page not found.",
           500: "Something went wrong on our side. Please try again."}.get(
        code, getattr(e, "description", "Bad request."))
    return render_template_string(ERR_HTML, code=code, msg=msg), code

# TEMPORARY ADMIN CREATION ROUTE
@app.route('/create-my-admin')
def create_my_admin():
    import sqlite3
    from werkzeug.security import generate_password_hash
    
    # Database connect karo
    db = sqlite3.connect(DB_PATH)
    
    # Check karo agar pehle se koi owner hai
    if db.execute("SELECT 1 FROM admins WHERE is_owner=1").fetchone():
        db.close()
        return "Owner already exists! Go to /login"
    
    # Naya owner banao
    try:
        db.execute("INSERT INTO admins(username, password_hash, is_owner) VALUES (?,?,1)",
                   ("admin", generate_password_hash("Admin@12345")))
        db.commit()
        msg = "✅ Admin Created! Username: admin | Password: Admin@12345. Please login and change password."
    except Exception as e:
        msg = f"Error: {e}"
    finally:
        db.close()
        
    return msg

if __name__ == "__main__":
    app.run()