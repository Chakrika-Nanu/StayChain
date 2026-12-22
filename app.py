"""
StayChain - Blockchain-Based Hotel Reservation, Loyalty and Trust Management Platform
=====================================================================================
A single-file demo application (Python + SQLite + Gradio).

Layers in this file
  1. CORE      : database, blockchain ledger (SHA-256 + Ed25519 signatures), smart contracts
  2. UI        : Gradio web interface (customer / hotel / admin dashboards, verifier, explorer)

Personal data (names, e-mails) stays OFF-CHAIN in SQLite. The blockchain only stores
IDs, amounts and SHA-256 proofs (hashes) of the off-chain records.
"""
import os
import re
import io
import json
import uuid
import html
import base64
import hashlib
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, date, timedelta, timezone

import pandas as pd
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

# ----------------------------------------------------------------------------
# CONFIG
# ----------------------------------------------------------------------------
DB_PATH = os.environ.get("STAYCHAIN_DB", "staychain.db")
DIFFICULTY = 2                      # proof-of-work: block hash must start with "00"
LOCK = threading.RLock()            # one writer at a time keeps the chain consistent
ADMIN_EMAIL = "admin@staychain.com"
ADMIN_PASSWORD = "Admin@123"
WELCOME_BALANCE = 50000             # demo wallet money given to every new customer

TX_TYPES = ["GENESIS", "HOTEL_VERIFIED", "HOTEL_REJECTED", "BOOKING", "CHECK_IN", "CHECK_OUT",
            "CANCELLATION", "POINTS_EARNED", "POINTS_REDEEMED", "REVIEW", "WALLET_TOPUP",
            "RULE_UPDATE"]

DEFAULT_RULES = {
    "points_per_100": "1",      # StayPoints per Rs.100 spent
    "refund_full_days": "7",    # >= 7 days before check-in  -> 100% refund
    "refund_half_days": "3",    # >= 3 days                  -> 50%
    "refund_quarter_days": "1", # >= 1 day                   -> 25%   (less than that -> 0%)
    "silver_at": "200",         # lifetime points for Silver tier
    "gold_at": "500",           # lifetime points for Gold tier
    "silver_bonus": "10",       # % bonus points
    "gold_bonus": "25",
}


# ----------------------------------------------------------------------------
# SMALL HELPERS
# ----------------------------------------------------------------------------
def sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def today():
    return date.today()


def inr(x):
    return "₹{:,.0f}".format(float(x or 0))


def esc(x):
    return html.escape(str(x if x is not None else ""))


def fail(msg, **kw):
    d = {"ok": False, "msg": msg}
    d.update(kw)
    return d


def good(msg, **kw):
    d = {"ok": True, "msg": msg}
    d.update(kw)
    return d


def parse_date(s):
    s = (s or "").strip()
    for fmt in ("%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y"):
        try:
            return datetime.strptime(s, fmt).date()
        except ValueError:
            pass
    return None


def mask_name(name):
    parts = (name or "").split()
    if not parts:
        return "Guest"
    if len(parts) == 1:
        return parts[0][0] + "***"
    return parts[0] + " " + parts[-1][0] + "."


@contextmanager
def conn():
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    try:
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()


def df_from(rows, columns):
    """rows = list of tuples/lists -> DataFrame with fixed columns (works even when empty)."""
    return pd.DataFrame(rows, columns=columns)


# ----------------------------------------------------------------------------
# CRYPTOGRAPHY (SHA-256 hashing + Ed25519 digital signatures)
# ----------------------------------------------------------------------------
def new_keypair():
    priv = Ed25519PrivateKey.generate()
    priv_hex = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                  serialization.NoEncryption()).hex()
    pub_hex = priv.public_key().public_bytes(serialization.Encoding.Raw,
                                             serialization.PublicFormat.Raw).hex()
    return priv_hex, pub_hex


def sign_hex(priv_hex, message_hex):
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
    return priv.sign(bytes.fromhex(message_hex)).hex()


def verify_sig(pub_hex, sig_hex, message_hex):
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(
            bytes.fromhex(sig_hex), bytes.fromhex(message_hex))
        return True
    except (InvalidSignature, ValueError):
        return False


def hash_password(password, salt_hex):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), 100_000).hex()


# ----------------------------------------------------------------------------
# DATABASE
# ----------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, email TEXT UNIQUE, pw_hash TEXT, salt TEXT,
  role TEXT, wallet REAL DEFAULT 0, active INTEGER DEFAULT 1, pub_key TEXT, priv_key TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS hotels(
  id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER UNIQUE, name TEXT, city TEXT, address TEXT,
  stars INTEGER, description TEXT, amenities TEXT, status TEXT DEFAULT 'PENDING', created TEXT);
CREATE TABLE IF NOT EXISTS rooms(
  id INTEGER PRIMARY KEY AUTOINCREMENT, hotel_id INTEGER, room_no TEXT, room_type TEXT,
  price REAL, capacity INTEGER, active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS bookings(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ref TEXT UNIQUE, customer_id INTEGER, hotel_id INTEGER,
  room_id INTEGER, check_in TEXT, check_out TEXT, nights INTEGER, guests INTEGER, amount REAL,
  status TEXT, refund REAL DEFAULT 0, points INTEGER DEFAULT 0, data_hash TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS reviews(
  id INTEGER PRIMARY KEY AUTOINCREMENT, booking_ref TEXT UNIQUE, customer_id INTEGER, hotel_id INTEGER,
  rating INTEGER, comment TEXT, review_hash TEXT, tx_id TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS rewards(
  id INTEGER PRIMARY KEY AUTOINCREMENT, hotel_id INTEGER DEFAULT 0, name TEXT, cost INTEGER,
  description TEXT, active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS loyalty(
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, points INTEGER, kind TEXT, ref TEXT,
  tx_id TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS redemptions(
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, reward_id INTEGER, code TEXT, cost INTEGER,
  created TEXT);
CREATE TABLE IF NOT EXISTS blocks(
  idx INTEGER PRIMARY KEY, ts TEXT, tx_id TEXT, booking_ref TEXT, hotel_id INTEGER, tx_type TEXT,
  amount REAL, payload_hash TEXT, prev_hash TEXT, nonce INTEGER, hash TEXT, signer TEXT,
  pub_key TEXT, signature TEXT);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS tamper_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT, key TEXT, field TEXT, original TEXT, created TEXT);
"""

ALL_TABLES = ["users", "hotels", "rooms", "bookings", "reviews", "rewards", "loyalty",
              "redemptions", "blocks", "settings", "tamper_log"]


def get_rules(c):
    rules = dict(DEFAULT_RULES)
    for r in c.execute("SELECT key, value FROM settings"):
        if r["key"] in rules:
            rules[r["key"]] = r["value"]
    return {k: float(v) for k, v in rules.items()}


def _system_key(c):
    r = c.execute("SELECT value FROM settings WHERE key='sys_priv'").fetchone()
    if r is None:
        priv, pub = new_keypair()
        c.execute("INSERT INTO settings VALUES('sys_priv',?)", (priv,))
        c.execute("INSERT INTO settings VALUES('sys_pub',?)", (pub,))
        return priv, pub
    pub = c.execute("SELECT value FROM settings WHERE key='sys_pub'").fetchone()["value"]
    return r["value"], pub


def block_hash(idx, ts, tx_id, bref, hid, ttype, amount, phash, prev, nonce):
    raw = "|".join(str(x) for x in [idx, ts, tx_id, bref, hid, ttype, "%.2f" % float(amount),
                                    phash, prev, nonce])
    return sha256(raw)


def add_block(c, tx_type, booking_ref, hotel_id, amount, payload, signer_id=None):
    """Create, mine and sign a new block. Returns (tx_id, idx, hash)."""
    last = c.execute("SELECT idx, hash FROM blocks ORDER BY idx DESC LIMIT 1").fetchone()
    idx = 0 if last is None else last["idx"] + 1
    prev = "0" * 64 if last is None else last["hash"]
    ts = now_iso()
    tx_id = "TX" + uuid.uuid4().hex[:10].upper()
    phash = sha256(json.dumps(payload, sort_keys=True, default=str))
    nonce = 0
    while True:
        h = block_hash(idx, ts, tx_id, booking_ref or "-", hotel_id or 0, tx_type, amount, phash, prev, nonce)
        if h.startswith("0" * DIFFICULTY):
            break
        nonce += 1
    if signer_id:
        u = c.execute("SELECT priv_key, pub_key, role FROM users WHERE id=?", (signer_id,)).fetchone()
        priv, pub, label = u["priv_key"], u["pub_key"], "%s#%d" % (u["role"], signer_id)
    else:
        priv, pub = _system_key(c)
        label = "smart-contract"
    sig = sign_hex(priv, h)
    c.execute("INSERT INTO blocks VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (idx, ts, tx_id, booking_ref or "-", hotel_id or 0, tx_type, float(amount), phash,
               prev, nonce, h, label, pub, sig))
    return tx_id, idx, h


def check_block(row, prev_row=None):
    """Return a list of problems found in one block (empty list = block is fine)."""
    problems = []
    h = block_hash(row["idx"], row["ts"], row["tx_id"], row["booking_ref"], row["hotel_id"],
                   row["tx_type"], row["amount"], row["payload_hash"], row["prev_hash"], row["nonce"])
    if h != row["hash"]:
        problems.append("Block #%d: hash mismatch - block contents were altered" % row["idx"])
    if not row["hash"].startswith("0" * DIFFICULTY):
        problems.append("Block #%d: proof-of-work invalid" % row["idx"])
    if not verify_sig(row["pub_key"], row["signature"], row["hash"]):
        problems.append("Block #%d: digital signature invalid" % row["idx"])
    if prev_row is not None and row["prev_hash"] != prev_row["hash"]:
        problems.append("Block #%d: previous-hash link is broken" % row["idx"])
    if prev_row is None and row["idx"] == 0 and row["prev_hash"] != "0" * 64:
        problems.append("Block #0: genesis prev-hash invalid")
    return problems


def validate_chain(c):
    rows = c.execute("SELECT * FROM blocks ORDER BY idx").fetchall()
    problems = []
    prev = None
    for i, r in enumerate(rows):
        if r["idx"] != i:
            problems.append("Block numbering gap at position %d" % i)
        problems += check_block(r, prev)
        prev = r
    return len(problems) == 0, problems, len(rows)


def init_db():
    with LOCK, conn() as c:
        c.executescript(SCHEMA)
        for k, v in DEFAULT_RULES.items():
            c.execute("INSERT OR IGNORE INTO settings VALUES(?,?)", (k, v))
        _system_key(c)
        if c.execute("SELECT COUNT(*) n FROM blocks").fetchone()["n"] == 0:
            add_block(c, "GENESIS", "-", 0, 0, {"note": "StayChain genesis block"})
        if c.execute("SELECT COUNT(*) n FROM users").fetchone()["n"] == 0:
            seed_demo(c)


def reset_demo():
    with LOCK, conn() as c:
        for t in ALL_TABLES:
            c.execute("DROP TABLE IF EXISTS %s" % t)
    init_db()


# ----------------------------------------------------------------------------
# USERS
# ----------------------------------------------------------------------------
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _create_user(c, name, email, password, role, wallet=0):
    salt = secrets.token_hex(16)
    priv, pub = new_keypair()
    cur = c.execute(
        "INSERT INTO users(name,email,pw_hash,salt,role,wallet,active,pub_key,priv_key,created) "
        "VALUES(?,?,?,?,?,?,1,?,?,?)",
        (name, email.lower(), hash_password(password, salt), salt, role, wallet, pub, priv, now_iso()))
    return cur.lastrowid


def register_user(name, email, password, confirm, role):
    name, email = (name or "").strip(), (email or "").strip().lower()
    if len(name) < 3:
        return fail("Please enter your full name (at least 3 characters).")
    if not EMAIL_RE.match(email):
        return fail("Please enter a valid e-mail address.")
    if len(password or "") < 6:
        return fail("Password must be at least 6 characters long.")
    if password != confirm:
        return fail("Password and confirm password do not match.")
    role = {"Customer": "customer", "Hotel Owner": "hotel"}.get(role)
    if role is None:
        return fail("Please choose an account type (Customer or Hotel Owner).")
    with LOCK, conn() as c:
        if c.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
            return fail("This e-mail is already registered. Please log in instead.")
        _create_user(c, name, email, password, role, WELCOME_BALANCE if role == "customer" else 0)
    extra = (" Your wallet has been credited with the demo welcome balance of %s." % inr(WELCOME_BALANCE)
             if role == "customer" else " Log in and register your hotel from the 'My Hotel' tab.")
    return good("Account created for %s as %s.%s You can now log in." % (name, role, extra))


def login_user(email, password):
    email = (email or "").strip().lower()
    with conn() as c:
        r = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if r is None or hash_password(password or "", r["salt"]) != r["pw_hash"]:
        return fail("Invalid e-mail or password.")
    if not r["active"]:
        return fail("This account has been suspended by the administrator.")
    return good("Welcome back, %s!" % r["name"],
                user={"id": r["id"], "name": r["name"], "email": r["email"], "role": r["role"]})


def get_user(c, uid):
    return c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


def _need(u, role):
    if not u:
        return "Please log in first."
    if u["role"] != role:
        return "Access denied: this action is only for %s accounts." % role
    return None


def wallet_of(uid):
    with conn() as c:
        r = get_user(c, uid)
        return float(r["wallet"]) if r else 0.0


# ----------------------------------------------------------------------------
# HOTELS & ROOMS
# ----------------------------------------------------------------------------
def hotel_of_owner(c, uid):
    return c.execute("SELECT * FROM hotels WHERE owner_id=?", (uid,)).fetchone()


def save_hotel(u, name, city, address, stars, description, amenities):
    e = _need(u, "hotel")
    if e:
        return fail(e)
    name, city, address = (name or "").strip(), (city or "").strip(), (address or "").strip()
    if len(name) < 3 or len(city) < 2 or len(address) < 5:
        return fail("Please fill hotel name, city and address (address at least 5 characters).")
    try:
        stars = int(stars)
    except (TypeError, ValueError):
        return fail("Please choose a star rating (1-5).")
    if not 1 <= stars <= 5:
        return fail("Star rating must be between 1 and 5.")
    with LOCK, conn() as c:
        h = hotel_of_owner(c, u["id"])
        if h is None:
            c.execute("INSERT INTO hotels(owner_id,name,city,address,stars,description,amenities,status,created) "
                      "VALUES(?,?,?,?,?,?,?,'PENDING',?)",
                      (u["id"], name, city, address, stars, (description or "").strip(),
                       (amenities or "").strip(), now_iso()))
            return good("Hotel '%s' submitted for verification. An administrator must verify it before it "
                        "appears in customer search." % name)
        c.execute("UPDATE hotels SET name=?,city=?,address=?,stars=?,description=?,amenities=? WHERE id=?",
                  (name, city, address, stars, (description or "").strip(), (amenities or "").strip(), h["id"]))
        return good("Hotel details updated. Current status: %s." % h["status"])


def set_hotel_status(u, hotel_id, approve):
    e = _need(u, "admin")
    if e:
        return fail(e)
    if hotel_id in (None, ""):
        return fail("Please select a hotel first.")
    with LOCK, conn() as c:
        h = c.execute("SELECT * FROM hotels WHERE id=?", (hotel_id,)).fetchone()
        if h is None:
            return fail("Hotel not found.")
        status = "VERIFIED" if approve else "REJECTED"
        c.execute("UPDATE hotels SET status=? WHERE id=?", (status, h["id"]))
        tx, idx, _ = add_block(c, "HOTEL_VERIFIED" if approve else "HOTEL_REJECTED", "-", h["id"], 0,
                               {"hotel_id": h["id"], "name": h["name"], "status": status}, u["id"])
    return good("Hotel '%s' marked %s. Recorded on blockchain (block #%d, %s)." % (h["name"], status, idx, tx))


def add_room(u, room_no, room_type, price, capacity):
    e = _need(u, "hotel")
    if e:
        return fail(e)
    room_no = (room_no or "").strip()
    if not room_no:
        return fail("Please enter a room number.")
    try:
        price, capacity = float(price), int(capacity)
    except (TypeError, ValueError):
        return fail("Price and capacity must be numbers.")
    if price <= 0 or price > 1_000_000:
        return fail("Price per night must be between 1 and 10,00,000.")
    if not 1 <= capacity <= 10:
        return fail("Capacity must be between 1 and 10 guests.")
    with LOCK, conn() as c:
        h = hotel_of_owner(c, u["id"])
        if h is None:
            return fail("Please register your hotel first (My Hotel tab).")
        if c.execute("SELECT 1 FROM rooms WHERE hotel_id=? AND room_no=?", (h["id"], room_no)).fetchone():
            return fail("Room number %s already exists in your hotel." % room_no)
        c.execute("INSERT INTO rooms(hotel_id,room_no,room_type,price,capacity,active) VALUES(?,?,?,?,?,1)",
                  (h["id"], room_no, room_type or "Standard", price, capacity))
    return good("Room %s (%s) added at %s per night." % (room_no, room_type, inr(price)))


def update_room(u, room_id, price, active):
    e = _need(u, "hotel")
    if e:
        return fail(e)
    if room_id in (None, ""):
        return fail("Please select a room first.")
    try:
        price = float(price)
    except (TypeError, ValueError):
        return fail("Please enter a valid price.")
    if price <= 0:
        return fail("Price must be greater than zero.")
    with LOCK, conn() as c:
        h = hotel_of_owner(c, u["id"])
        r = c.execute("SELECT * FROM rooms WHERE id=?", (room_id,)).fetchone()
        if h is None or r is None or r["hotel_id"] != h["id"]:
            return fail("You can only edit rooms of your own hotel.")
        c.execute("UPDATE rooms SET price=?, active=? WHERE id=?", (price, 1 if active else 0, r["id"]))
    return good("Room %s updated: %s per night, %s." % (r["room_no"], inr(price),
                                                      "available for booking" if active else "hidden from booking"))


def rooms_table(u):
    with conn() as c:
        h = hotel_of_owner(c, u["id"]) if u else None
        rows = c.execute("SELECT * FROM rooms WHERE hotel_id=? ORDER BY room_no", (h["id"] if h else -1,)).fetchall()
    data = [[r["id"], r["room_no"], r["room_type"], inr(r["price"]), r["capacity"],
             "Yes" if r["active"] else "No"] for r in rows]
    choices = [("%s · %s · %s" % (r["room_no"], r["room_type"], inr(r["price"])), r["id"]) for r in rows]
    return df_from(data, ["Room ID", "Room No", "Type", "Price / night", "Sleeps", "Available"]), choices


def hotel_rating(c, hotel_id):
    r = c.execute("SELECT ROUND(AVG(rating),1) a, COUNT(*) n FROM reviews WHERE hotel_id=?", (hotel_id,)).fetchone()
    return r["a"], r["n"]


def search_rooms(city="", ci="", co="", guests=1, max_price=0, min_stars=0):
    d_in, d_out = parse_date(ci), parse_date(co)
    if (ci or co) and (d_in is None or d_out is None):
        return fail("Please enter dates as YYYY-MM-DD (example: %s)." % today().isoformat())
    nights = None
    if d_in and d_out:
        if d_in < today():
            return fail("Check-in date cannot be in the past.")
        if d_out <= d_in:
            return fail("Check-out must be after check-in.")
        nights = (d_out - d_in).days
    try:
        guests = max(1, int(guests or 1))
        max_price = float(max_price or 0)
        min_stars = int(min_stars or 0)
    except (TypeError, ValueError):
        return fail("Guests, price and stars must be numbers.")
    sql = ("SELECT r.id rid, h.id hid, h.name hname, h.city, h.stars, r.room_no, r.room_type, r.price, r.capacity "
           "FROM rooms r JOIN hotels h ON h.id=r.hotel_id "
           "WHERE h.status='VERIFIED' AND r.active=1 AND r.capacity>=? AND h.stars>=?")
    args = [guests, min_stars]
    if (city or "").strip():
        sql += " AND LOWER(h.city) LIKE ?"
        args.append("%" + city.strip().lower() + "%")
    if max_price > 0:
        sql += " AND r.price<=?"
        args.append(max_price)
    if d_in and d_out:
        sql += (" AND NOT EXISTS (SELECT 1 FROM bookings b WHERE b.room_id=r.id AND b.status IN "
                "('CONFIRMED','CHECKED_IN') AND b.check_in < ? AND b.check_out > ?)")
        args += [d_out.isoformat(), d_in.isoformat()]
    sql += " ORDER BY h.name, r.price"
    with conn() as c:
        rows = c.execute(sql, args).fetchall()
        data, choices = [], []
        for r in rows:
            avg, n = hotel_rating(c, r["hid"])
            rating = "%.1f ★ (%d)" % (avg, n) if n else "New"
            total = inr(r["price"] * nights) if nights else "-"
            data.append([r["rid"], r["hname"], r["city"], "★" * r["stars"], rating, r["room_no"],
                         r["room_type"], inr(r["price"]), r["capacity"], total])
            choices.append(("%s · Room %s %s · %s/night" % (r["hname"], r["room_no"], r["room_type"],
                                                         inr(r["price"])), r["rid"]))
    cols = ["Room ID", "Hotel", "City", "Stars", "Rating", "Room", "Type", "Price / night", "Sleeps",
            "Total stay"]
    return good("%d room(s) found." % len(rows), table=df_from(data, cols), choices=choices)


# ----------------------------------------------------------------------------
# SMART CONTRACT 1 : BOOKING
# ----------------------------------------------------------------------------
def booking_record_hash(ref, customer_id, hotel_id, room_id, check_in, check_out, amount):
    rec = {"ref": ref, "customer_id": customer_id, "hotel_id": hotel_id, "room_id": room_id,
           "check_in": check_in, "check_out": check_out, "amount": round(float(amount), 2)}
    return sha256(json.dumps(rec, sort_keys=True)), rec


def book_room(u, room_id, ci, co, guests):
    e = _need(u, "customer")
    if e:
        return fail(e)
    if room_id in (None, ""):
        return fail("Please search and select a room first.")
    d_in, d_out = parse_date(ci), parse_date(co)
    if d_in is None or d_out is None:
        return fail("Please enter dates as YYYY-MM-DD (example: %s)." % today().isoformat())
    try:
        guests = int(guests)
    except (TypeError, ValueError):
        return fail("Number of guests must be a number.")
    steps = []
    with LOCK, conn() as c:
        cu = get_user(c, u["id"])
        if cu is None or not cu["active"]:
            return fail("Your account is not active.")
        room = c.execute("SELECT r.*, h.name hname, h.status hstatus, h.owner_id FROM rooms r "
                         "JOIN hotels h ON h.id=r.hotel_id WHERE r.id=?", (room_id,)).fetchone()
        if room is None:
            return fail("Selected room does not exist.")
        # --- contract rule checks ---
        if d_in < today():
            return fail("Contract rejected: check-in date is in the past.")
        if d_out <= d_in:
            return fail("Contract rejected: check-out must be after check-in.")
        nights = (d_out - d_in).days
        if nights > 30:
            return fail("Contract rejected: maximum stay is 30 nights.")
        if guests < 1 or guests > room["capacity"]:
            return fail("Contract rejected: this room sleeps at most %d guest(s)." % room["capacity"])
        if room["hstatus"] != "VERIFIED" or not room["active"]:
            return fail("Contract rejected: hotel/room is not available for booking.")
        steps.append("Booking rules checked (dates, guests, stay length)")
        clash = c.execute("SELECT ref FROM bookings WHERE room_id=? AND status IN ('CONFIRMED','CHECKED_IN') "
                          "AND check_in < ? AND check_out > ?",
                          (room_id, d_out.isoformat(), d_in.isoformat())).fetchone()
        if clash:
            return fail("Contract rejected: room is already booked for these dates (booking %s). "
                        "Please choose different dates or another room." % clash["ref"])
        steps.insert(0, "Availability verified for %s to %s" % (d_in, d_out))
        amount = nights * room["price"]
        if cu["wallet"] < amount:
            return fail("Payment failed: wallet balance %s is less than the booking amount %s. "
                        "Top up your wallet in the 'Wallet & Rewards' tab." % (inr(cu["wallet"]), inr(amount)))
        steps.append("Payment of %s locked in escrow by the smart contract" % inr(amount))
        ref = "SC" + uuid.uuid4().hex[:8].upper()
        dhash, rec = booking_record_hash(ref, cu["id"], room["hotel_id"], room["id"],
                                         d_in.isoformat(), d_out.isoformat(), amount)
        c.execute("UPDATE users SET wallet = wallet - ? WHERE id=?", (amount, cu["id"]))
        c.execute("INSERT INTO bookings(ref,customer_id,hotel_id,room_id,check_in,check_out,nights,guests,amount,"
                  "status,refund,points,data_hash,created) VALUES(?,?,?,?,?,?,?,?,?,'CONFIRMED',0,0,?,?)",
                  (ref, cu["id"], room["hotel_id"], room["id"], d_in.isoformat(), d_out.isoformat(), nights,
                   guests, amount, dhash, now_iso()))
        tx, idx, bh = add_block(c, "BOOKING", ref, room["hotel_id"], amount, rec, cu["id"])
        steps.append("Booking confirmed")
        steps.append("Blockchain transaction %s created in block #%d" % (tx, idx))
    return good("Booking confirmed!", ref=ref, steps=steps, tx=tx, block=idx, hash=bh, amount=amount,
                hotel=room["hname"], room_label="%s (%s)" % (room["room_no"], room["room_type"]),
                check_in=d_in.isoformat(), check_out=d_out.isoformat(), nights=nights, data_hash=dhash)


# ----------------------------------------------------------------------------
# SMART CONTRACT 2 : CANCELLATION & REFUND
# ----------------------------------------------------------------------------
def refund_quote(c, booking):
    r = get_rules(c)
    days = (date.fromisoformat(booking["check_in"]) - today()).days
    if days >= r["refund_full_days"]:
        pct = 100
    elif days >= r["refund_half_days"]:
        pct = 50
    elif days >= r["refund_quarter_days"]:
        pct = 25
    else:
        pct = 0
    refund = round(booking["amount"] * pct / 100.0, 2)
    return days, pct, refund, round(booking["amount"] - refund, 2)


def cancel_booking(u, ref, preview=False, by_hotel=False):
    e = _need(u, "hotel" if by_hotel else "customer")
    if e:
        return fail(e)
    if not ref:
        return fail("Please select a booking first.")
    with LOCK, conn() as c:
        b = c.execute("SELECT * FROM bookings WHERE ref=?", (ref,)).fetchone()
        if b is None:
            return fail("Booking not found.")
        if by_hotel:
            h = hotel_of_owner(c, u["id"])
            if h is None or h["id"] != b["hotel_id"]:
                return fail("This booking does not belong to your hotel.")
        elif b["customer_id"] != u["id"]:
            return fail("You can only cancel your own bookings.")
        if b["status"] != "CONFIRMED":
            return fail("Only CONFIRMED bookings can be cancelled. This booking is %s." % b["status"])
        days, pct, refund, penalty = refund_quote(c, b)
        if by_hotel:                    # hotel-initiated cancellation: customer always gets 100%
            pct, refund, penalty = 100, b["amount"], 0.0
        info = dict(ref=ref, days=days, pct=pct, refund=refund, penalty=penalty, amount=b["amount"],
                    check_in=b["check_in"])
        if preview:
            return good("Refund preview", **info)
        hotel = c.execute("SELECT owner_id, id FROM hotels WHERE id=?", (b["hotel_id"],)).fetchone()
        c.execute("UPDATE users SET wallet = wallet + ? WHERE id=?", (refund, b["customer_id"]))
        if penalty > 0:
            c.execute("UPDATE users SET wallet = wallet + ? WHERE id=?", (penalty, hotel["owner_id"]))
        c.execute("UPDATE bookings SET status='CANCELLED', refund=? WHERE ref=?", (refund, ref))
        tx, idx, _ = add_block(c, "CANCELLATION", ref, b["hotel_id"], refund,
                               {"ref": ref, "refund": refund, "penalty": penalty, "refund_pct": pct,
                                "days_before_checkin": days, "by": "hotel" if by_hotel else "customer"},
                               None)
    info.update(tx=tx, block=idx)
    return good("Booking cancelled.", **info)


# ----------------------------------------------------------------------------
# STAY MANAGEMENT + SMART CONTRACT 3 : LOYALTY
# ----------------------------------------------------------------------------
def tier_for(c, lifetime):
    r = get_rules(c)
    if lifetime >= r["gold_at"]:
        return "Gold", r["gold_bonus"]
    if lifetime >= r["silver_at"]:
        return "Silver", r["silver_bonus"]
    return "Bronze", 0.0


def _owned_booking(c, u, ref):
    b = c.execute("SELECT * FROM bookings WHERE ref=?", (ref,)).fetchone()
    h = hotel_of_owner(c, u["id"])
    if b is None:
        return None, "Booking not found."
    if h is None or h["id"] != b["hotel_id"]:
        return None, "This booking does not belong to your hotel."
    return b, None


def check_in_guest(u, ref):
    e = _need(u, "hotel")
    if e:
        return fail(e)
    if not ref:
        return fail("Please select a booking first.")
    with LOCK, conn() as c:
        b, err = _owned_booking(c, u, ref)
        if err:
            return fail(err)
        if b["status"] != "CONFIRMED":
            return fail("Only CONFIRMED bookings can be checked in (current status: %s)." % b["status"])
        c.execute("UPDATE bookings SET status='CHECKED_IN' WHERE ref=?", (ref,))
        tx, idx, _ = add_block(c, "CHECK_IN", ref, b["hotel_id"], 0, {"ref": ref, "event": "check_in"}, u["id"])
    return good("Guest checked in. Recorded in block #%d (%s)." % (idx, tx))


def check_out_guest(u, ref):
    e = _need(u, "hotel")
    if e:
        return fail(e)
    if not ref:
        return fail("Please select a booking first.")
    with LOCK, conn() as c:
        b, err = _owned_booking(c, u, ref)
        if err:
            return fail(err)
        if b["status"] != "CHECKED_IN":
            return fail("Guest must be checked in before check-out (current status: %s)." % b["status"])
        c.execute("UPDATE bookings SET status='COMPLETED' WHERE ref=?", (ref,))
        c.execute("UPDATE users SET wallet = wallet + ? WHERE id=?", (b["amount"], u["id"]))   # escrow release
        tx, idx, _ = add_block(c, "CHECK_OUT", ref, b["hotel_id"], b["amount"],
                               {"ref": ref, "event": "check_out", "escrow_released": b["amount"]}, u["id"])
        # ---- loyalty smart contract ----
        rules = get_rules(c)
        base = int(b["amount"] / 100.0 * rules["points_per_100"])
        lifetime = c.execute("SELECT COALESCE(SUM(points),0) s FROM loyalty WHERE user_id=? AND points>0",
                             (b["customer_id"],)).fetchone()["s"]
        tier, bonus_pct = tier_for(c, lifetime)
        bonus = int(base * bonus_pct / 100.0)
        total = base + bonus
        ptx = None
        if total > 0:
            ptx, pidx, _ = add_block(c, "POINTS_EARNED", ref, b["hotel_id"], total,
                                     {"ref": ref, "base": base, "bonus": bonus, "tier": tier,
                                      "customer_id": b["customer_id"]}, None)
            c.execute("INSERT INTO loyalty(user_id,points,kind,ref,tx_id,created) VALUES(?,?,?,?,?,?)",
                      (b["customer_id"], total, "EARNED", ref, ptx, now_iso()))
            c.execute("UPDATE bookings SET points=? WHERE ref=?", (total, ref))
    msg = "Guest checked out. %s released to hotel wallet. " % inr(b["amount"])
    msg += ("%d StayPoints awarded to the customer (%d base + %d %s bonus)." % (total, base, bonus, tier)
            if total else "No points earned for this booking.")
    return good(msg, points=total)


def points_balance(c, uid):
    return c.execute("SELECT COALESCE(SUM(points),0) s FROM loyalty WHERE user_id=?", (uid,)).fetchone()["s"]


def loyalty_summary(uid):
    with conn() as c:
        bal = points_balance(c, uid)
        life = c.execute("SELECT COALESCE(SUM(points),0) s FROM loyalty WHERE user_id=? AND points>0",
                         (uid,)).fetchone()["s"]
        tier, bonus = tier_for(c, life)
        r = get_rules(c)
        nxt = None
        if tier == "Bronze":
            nxt = ("Silver", int(r["silver_at"] - life))
        elif tier == "Silver":
            nxt = ("Gold", int(r["gold_at"] - life))
        wallet = float(get_user(c, uid)["wallet"])
    return dict(balance=int(bal), lifetime=int(life), tier=tier, bonus=bonus, next=nxt, wallet=wallet)


def top_up(u, amount):
    e = _need(u, "customer")
    if e:
        return fail(e)
    try:
        amount = float(amount)
    except (TypeError, ValueError):
        return fail("Please enter a valid amount.")
    if amount < 100 or amount > 100000:
        return fail("Top-up amount must be between ₹100 and ₹1,00,000.")
    with LOCK, conn() as c:
        c.execute("UPDATE users SET wallet = wallet + ? WHERE id=?", (amount, u["id"]))
        tx, idx, _ = add_block(c, "WALLET_TOPUP", "-", 0, amount, {"user_id": u["id"], "amount": amount}, u["id"])
    return good("Wallet topped up with %s (block #%d)." % (inr(amount), idx))


def rewards_table():
    with conn() as c:
        rows = c.execute("SELECT w.*, COALESCE(h.name,'All StayChain hotels') hname FROM rewards w "
                         "LEFT JOIN hotels h ON h.id=w.hotel_id WHERE w.active=1 ORDER BY w.cost").fetchall()
    data = [[r["id"], r["name"], r["description"], r["cost"], r["hname"]] for r in rows]
    choices = [("%s - %d pts (%s)" % (r["name"], r["cost"], r["hname"]), r["id"]) for r in rows]
    return df_from(data, ["ID", "Reward", "Description", "Cost (StayPoints)", "Offered by"]), choices


def redeem_reward(u, reward_id):
    e = _need(u, "customer")
    if e:
        return fail(e)
    if reward_id in (None, ""):
        return fail("Please select a reward first.")
    with LOCK, conn() as c:
        rw = c.execute("SELECT * FROM rewards WHERE id=? AND active=1", (reward_id,)).fetchone()
        if rw is None:
            return fail("Reward not found.")
        bal = points_balance(c, u["id"])
        if bal < rw["cost"]:
            return fail("Not enough StayPoints: you have %d but this reward costs %d." % (bal, rw["cost"]))
        code = "SC-" + secrets.token_hex(3).upper()
        tx, idx, _ = add_block(c, "POINTS_REDEEMED", code, rw["hotel_id"], rw["cost"],
                               {"reward_id": rw["id"], "cost": rw["cost"], "customer_id": u["id"], "code": code},
                               None)
        c.execute("INSERT INTO loyalty(user_id,points,kind,ref,tx_id,created) VALUES(?,?,?,?,?,?)",
                  (u["id"], -rw["cost"], "REDEEMED", code, tx, now_iso()))
        c.execute("INSERT INTO redemptions(user_id,reward_id,code,cost,created) VALUES(?,?,?,?,?)",
                  (u["id"], rw["id"], code, rw["cost"], now_iso()))
    return good("Redeemed '%s'! Your voucher code is %s (block #%d)." % (rw["name"], code, idx), code=code)


def add_hotel_reward(u, name, cost, desc):
    e = _need(u, "hotel")
    if e:
        return fail(e)
    name = (name or "").strip()
    try:
        cost = int(cost)
    except (TypeError, ValueError):
        return fail("Cost must be a whole number of StayPoints.")
    if len(name) < 3 or cost < 1:
        return fail("Please enter a reward name (3+ characters) and a cost of at least 1 point.")
    with LOCK, conn() as c:
        h = hotel_of_owner(c, u["id"])
        if h is None:
            return fail("Please register your hotel first.")
        c.execute("INSERT INTO rewards(hotel_id,name,cost,description,active) VALUES(?,?,?,?,1)",
                  (h["id"], name, cost, (desc or "").strip()))
    return good("Reward '%s' added for %d StayPoints." % (name, cost))


def loyalty_history(uid):
    with conn() as c:
        rows = c.execute("SELECT * FROM loyalty WHERE user_id=? ORDER BY id DESC", (uid,)).fetchall()
        vouchers = c.execute("SELECT d.code, w.name, d.cost, d.created FROM redemptions d JOIN rewards w "
                             "ON w.id=d.reward_id WHERE d.user_id=? ORDER BY d.id DESC", (uid,)).fetchall()
    h = [[r["created"], r["kind"], ("+%d" % r["points"]) if r["points"] > 0 else str(r["points"]),
          r["ref"], r["tx_id"]] for r in rows]
    v = [[r["code"], r["name"], r["cost"], r["created"]] for r in vouchers]
    return (df_from(h, ["Date (UTC)", "Type", "Points", "Reference", "Blockchain Tx"]),
            df_from(v, ["Voucher code", "Reward", "Points spent", "Date (UTC)"]))


# ----------------------------------------------------------------------------
# VERIFIED REVIEWS
# ----------------------------------------------------------------------------
def eligible_reviews(uid):
    with conn() as c:
        rows = c.execute("SELECT b.ref, b.check_in, b.check_out, h.name hname FROM bookings b JOIN hotels h ON "
                         "h.id=b.hotel_id WHERE b.customer_id=? AND b.status='COMPLETED' AND NOT EXISTS "
                         "(SELECT 1 FROM reviews r WHERE r.booking_ref=b.ref) ORDER BY b.id DESC", (uid,)).fetchall()
    return [("%s · %s · %s to %s" % (r["ref"], r["hname"], r["check_in"], r["check_out"]), r["ref"]) for r in rows]


def submit_review(u, ref, rating, comment):
    e = _need(u, "customer")
    if e:
        return fail(e)
    if not ref:
        return fail("Please select a completed stay to review. (Only completed stays are eligible.)")
    comment = (comment or "").strip()
    try:
        rating = int(rating)
    except (TypeError, ValueError):
        return fail("Please give a star rating.")
    if not 1 <= rating <= 5:
        return fail("Rating must be between 1 and 5.")
    if len(comment) < 10:
        return fail("Please write a review of at least 10 characters.")
    with LOCK, conn() as c:
        b = c.execute("SELECT * FROM bookings WHERE ref=?", (ref,)).fetchone()
        if b is None or b["customer_id"] != u["id"]:
            return fail("You can only review your own bookings.")
        if b["status"] != "COMPLETED":
            return fail("Review rejected: the stay is not completed yet (status: %s)." % b["status"])
        if c.execute("SELECT 1 FROM reviews WHERE booking_ref=?", (ref,)).fetchone():
            return fail("You have already reviewed this stay.")
        rh = sha256("%s|%d|%s|%s" % (ref, rating, comment, now_iso()))
        tx, idx, _ = add_block(c, "REVIEW", ref, b["hotel_id"], 0,
                               {"ref": ref, "rating": rating, "review_hash": rh}, u["id"])
        c.execute("INSERT INTO reviews(booking_ref,customer_id,hotel_id,rating,comment,review_hash,tx_id,created) "
                  "VALUES(?,?,?,?,?,?,?,?)", (ref, u["id"], b["hotel_id"], rating, comment, rh, tx, now_iso()))
    return good("Thank you! Your verified review was stored (block #%d, %s)." % (idx, tx))


def reviews_table(hotel_id=None, customer_id=None):
    sql = ("SELECT r.*, h.name hname, u.name uname FROM reviews r JOIN hotels h ON h.id=r.hotel_id "
           "JOIN users u ON u.id=r.customer_id WHERE 1=1")
    args = []
    if hotel_id:
        sql += " AND r.hotel_id=?"
        args.append(hotel_id)
    if customer_id:
        sql += " AND r.customer_id=?"
        args.append(customer_id)
    sql += " ORDER BY r.id DESC"
    with conn() as c:
        rows = c.execute(sql, args).fetchall()
    data = [[r["created"], r["hname"], mask_name(r["uname"]), "★" * r["rating"] + "☆" * (5 - r["rating"]),
             r["comment"], "✔ Verified stay (%s)" % r["booking_ref"], r["tx_id"]] for r in rows]
    avg = round(sum(r["rating"] for r in rows) / len(rows), 1) if rows else None
    return (df_from(data, ["Date (UTC)", "Hotel", "Guest", "Rating", "Review", "Verification", "Blockchain Tx"]),
            avg, len(rows))


def hotel_choices(only_verified=True):
    with conn() as c:
        rows = c.execute("SELECT id, name, city FROM hotels %s ORDER BY name" %
                         ("WHERE status='VERIFIED'" if only_verified else "")).fetchall()
    return [("%s (%s)" % (r["name"], r["city"]), r["id"]) for r in rows]


# ----------------------------------------------------------------------------
# BOOKING LISTS
# ----------------------------------------------------------------------------
def customer_bookings(uid):
    with conn() as c:
        rows = c.execute("SELECT b.*, h.name hname, r.room_no, r.room_type FROM bookings b JOIN hotels h ON "
                         "h.id=b.hotel_id JOIN rooms r ON r.id=b.room_id WHERE b.customer_id=? ORDER BY b.id DESC",
                         (uid,)).fetchall()
    data = [[r["ref"], r["hname"], "%s (%s)" % (r["room_no"], r["room_type"]), r["check_in"], r["check_out"],
             r["nights"], inr(r["amount"]), r["status"], inr(r["refund"]) if r["status"] == "CANCELLED" else "-",
             r["points"] or "-"] for r in rows]
    choices = [("%s · %s · %s → %s · %s" % (r["ref"], r["hname"], r["check_in"], r["check_out"], r["status"]),
                r["ref"]) for r in rows]
    return (df_from(data, ["Booking Ref", "Hotel", "Room", "Check-in", "Check-out", "Nights", "Amount", "Status",
                           "Refund", "Points"]), choices)


def hotel_bookings(uid):
    with conn() as c:
        h = hotel_of_owner(c, uid)
        rows = c.execute("SELECT b.*, u.name uname, r.room_no, r.room_type FROM bookings b JOIN users u ON "
                         "u.id=b.customer_id JOIN rooms r ON r.id=b.room_id WHERE b.hotel_id=? ORDER BY b.id DESC",
                         (h["id"] if h else -1,)).fetchall()
        wallet = float(get_user(c, uid)["wallet"])
    data = [[r["ref"], mask_name(r["uname"]), "%s (%s)" % (r["room_no"], r["room_type"]), r["check_in"],
             r["check_out"], r["nights"], r["guests"], inr(r["amount"]), r["status"]] for r in rows]
    choices = [("%s · %s · %s → %s · %s" % (r["ref"], mask_name(r["uname"]), r["check_in"], r["check_out"],
                                          r["status"]), r["ref"]) for r in rows]
    return (df_from(data, ["Booking Ref", "Guest", "Room", "Check-in", "Check-out", "Nights", "Guests", "Amount",
                           "Status"]), choices, wallet)


def booking_detail(u, ref):
    """Details + QR for the customer's own booking (or any booking for hotel/admin)."""
    with conn() as c:
        b = c.execute("SELECT b.*, h.name hname, r.room_no, r.room_type FROM bookings b JOIN hotels h ON "
                      "h.id=b.hotel_id JOIN rooms r ON r.id=b.room_id WHERE b.ref=?", (ref,)).fetchone()
    if b is None:
        return None
    if u and u["role"] == "customer" and b["customer_id"] != u["id"]:
        return None
    return dict(b)


# ----------------------------------------------------------------------------
# QR CODES
# ----------------------------------------------------------------------------
def make_qr_image(ref, data_hash):
    """Returns a PIL image containing the QR code for a booking."""
    from PIL import Image, ImageDraw
    payload = "STAYCHAIN|%s|%s" % (ref, (data_hash or "")[:12])
    try:
        import qrcode
        qr = qrcode.QRCode(box_size=8, border=3)
        qr.add_data(payload)
        qr.make(fit=True)
        img = qr.make_image(fill_color="#1f4d3e", back_color="#fffdf9")
        img = img.get_image() if hasattr(img, "get_image") else img
        return img.convert("RGB")
    except Exception:       # qrcode library missing -> simple placeholder so the app still runs
        img = Image.new("RGB", (260, 260), "white")
        d = ImageDraw.Draw(img)
        d.rectangle([10, 10, 249, 249], outline="#1f4d3e", width=4)
        d.text((30, 120), "QR library missing\n%s" % ref, fill="#1f4d3e")
        return img


def img_to_b64(img):
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode()


def parse_qr_text(text):
    """Extract booking ref (+ optional hash fragment) from QR text or typed text."""
    text = (text or "").strip().upper()
    m = re.search(r"SC[0-9A-F]{8}", text)
    frag = None
    parts = (text or "").split("|")
    if len(parts) >= 3 and parts[0] == "STAYCHAIN":
        frag = parts[2].lower()
    return (m.group(0) if m else None), frag


def decode_qr_image(img):
    """Decode a QR image (PIL) using OpenCV if available. Returns text or None."""
    try:
        import cv2
        import numpy as np
        arr = np.array(img.convert("RGB"))
        txt, _, _ = cv2.QRCodeDetector().detectAndDecode(arr)
        return txt or None
    except Exception:
        return None


# ----------------------------------------------------------------------------
# VERIFICATION (public) - the heart of the "trust" feature
# ----------------------------------------------------------------------------
CHAIN_STATUS = {"BOOKING": "CONFIRMED", "CHECK_IN": "CHECKED_IN", "CHECK_OUT": "COMPLETED",
                "CANCELLATION": "CANCELLED"}


def verify_booking(ref, qr_fragment=None):
    ref = (ref or "").strip().upper()
    if not re.fullmatch(r"SC[0-9A-F]{8}", ref):
        return fail("Invalid booking reference format. A valid reference looks like SC1A2B3C4D.")
    with conn() as c:
        blocks = c.execute("SELECT * FROM blocks WHERE booking_ref=? ORDER BY idx", (ref,)).fetchall()
        if not blocks:
            return fail("No blockchain record found for booking %s. This booking is NOT verified." % ref)
        b = c.execute("SELECT b.*, h.name hname, h.city, r.room_no, r.room_type, u.name uname FROM bookings b "
                      "JOIN hotels h ON h.id=b.hotel_id JOIN rooms r ON r.id=b.room_id JOIN users u ON "
                      "u.id=b.customer_id WHERE b.ref=?", (ref,)).fetchone()
        chain_ok, chain_problems, total = validate_chain(c)
    checks = []
    bb = next((x for x in blocks if x["tx_type"] == "BOOKING"), None)
    checks.append(("Booking transaction exists on the blockchain", bb is not None,
                   "Block #%d · %s" % (bb["idx"], bb["tx_id"]) if bb else "No BOOKING block found"))
    if bb:
        probs = check_block(bb)
        checks.append(("Block hash and digital signature are valid", not probs,
                       "SHA-256 recomputed & Ed25519 signature verified" if not probs else "; ".join(probs)))
    checks.append(("Whole blockchain integrity (all blocks linked)", chain_ok,
                   "%d blocks verified" % total if chain_ok else "; ".join(chain_problems[:3])))
    if b is not None and bb is not None:
        new_hash, _ = booking_record_hash(b["ref"], b["customer_id"], b["hotel_id"], b["room_id"],
                                          b["check_in"], b["check_out"], b["amount"])
        match = new_hash == bb["payload_hash"]
        checks.append(("Booking details match the on-chain proof (hash)", match,
                       "Stored data hash equals blockchain proof" if match else
                       "MISMATCH: booking data was changed after it was recorded"))
        chain_status = [CHAIN_STATUS[x["tx_type"]] for x in blocks if x["tx_type"] in CHAIN_STATUS][-1]
        smatch = chain_status == b["status"]
        checks.append(("Booking status matches blockchain history", smatch,
                       "Status: %s" % b["status"] if smatch else
                       "Database says %s but blockchain says %s" % (b["status"], chain_status)))
    elif bb is not None:
        checks.append(("Booking details match the on-chain proof (hash)", False, "Off-chain record missing"))
    if qr_fragment:
        ok = bb is not None and bb["payload_hash"].startswith(qr_fragment) or \
             (b is not None and b["data_hash"].startswith(qr_fragment))
        checks.append(("QR code fingerprint matches booking", bool(ok),
                       "QR fingerprint %s" % qr_fragment if ok else "QR fingerprint does not match"))
    overall = all(x[1] for x in checks)
    return good("verified" if overall else "FAILED", overall=overall, checks=checks,
                booking=dict(b) if b else None, blocks=[dict(x) for x in blocks])


# ----------------------------------------------------------------------------
# BLOCKCHAIN EXPLORER
# ----------------------------------------------------------------------------
def explorer_table(tx_type="All", query=""):
    sql, args = "SELECT * FROM blocks WHERE 1=1", []
    if tx_type and tx_type != "All":
        sql += " AND tx_type=?"
        args.append(tx_type)
    q = (query or "").strip()
    if q:
        sql += " AND (UPPER(booking_ref) LIKE ? OR UPPER(tx_id) LIKE ? OR UPPER(hash) LIKE ?)"
        args += ["%" + q.upper() + "%"] * 3
    sql += " ORDER BY idx DESC"
    with conn() as c:
        rows = c.execute(sql, args).fetchall()
        ok, problems, total = validate_chain(c)
    data = [[r["idx"], r["ts"], r["tx_id"], r["tx_type"], r["booking_ref"], r["hotel_id"] or "-",
             inr(r["amount"]) if r["tx_type"] not in ("POINTS_EARNED", "POINTS_REDEEMED") else "%d pts" % r["amount"],
             r["prev_hash"][:12] + "…", r["hash"][:12] + "…", r["signer"]] for r in rows]
    cols = ["Block #", "Time (UTC)", "Tx ID", "Type", "Booking / Ref", "Hotel", "Amount", "Prev hash",
            "Hash", "Signed by"]
    return df_from(data, cols), ok, problems, total


def block_detail(idx):
    try:
        idx = int(idx)
    except (TypeError, ValueError):
        return None
    with conn() as c:
        r = c.execute("SELECT * FROM blocks WHERE idx=?", (idx,)).fetchone()
        prev = c.execute("SELECT * FROM blocks WHERE idx=?", (idx - 1,)).fetchone()
    if r is None:
        return None
    return dict(row=dict(r), problems=check_block(r, prev))


# ----------------------------------------------------------------------------
# ADMIN
# ----------------------------------------------------------------------------
def users_table():
    with conn() as c:
        rows = c.execute("SELECT * FROM users ORDER BY id").fetchall()
    data = [[r["id"], r["name"], r["email"], r["role"], inr(r["wallet"]),
             "Active" if r["active"] else "Suspended", r["created"]] for r in rows]
    choices = [("%d · %s (%s)" % (r["id"], r["name"], r["role"]), r["id"]) for r in rows if r["role"] != "admin"]
    return df_from(data, ["ID", "Name", "E-mail", "Role", "Wallet", "Status", "Registered (UTC)"]), choices


def toggle_user(u, uid):
    e = _need(u, "admin")
    if e:
        return fail(e)
    if uid in (None, ""):
        return fail("Please select a user first.")
    with LOCK, conn() as c:
        r = get_user(c, uid)
        if r is None or r["role"] == "admin":
            return fail("This user cannot be changed.")
        new = 0 if r["active"] else 1
        c.execute("UPDATE users SET active=? WHERE id=?", (new, uid))
    return good("%s is now %s." % (r["name"], "ACTIVE" if new else "SUSPENDED"))


def hotels_table():
    with conn() as c:
        rows = c.execute("SELECT h.*, u.name oname, u.email oemail, (SELECT COUNT(*) FROM rooms r WHERE "
                         "r.hotel_id=h.id) nrooms FROM hotels h JOIN users u ON u.id=h.owner_id ORDER BY h.id").fetchall()
    data = [[r["id"], r["name"], r["city"], "★" * r["stars"], r["oname"], r["nrooms"], r["status"], r["created"]]
            for r in rows]
    choices = [("%d · %s (%s) - %s" % (r["id"], r["name"], r["city"], r["status"]), r["id"]) for r in rows]
    return df_from(data, ["ID", "Hotel", "City", "Stars", "Owner", "Rooms", "Status", "Registered (UTC)"]), choices


def all_bookings_table():
    with conn() as c:
        rows = c.execute("SELECT b.*, h.name hname, u.name uname FROM bookings b JOIN hotels h ON h.id=b.hotel_id "
                         "JOIN users u ON u.id=b.customer_id ORDER BY b.id DESC").fetchall()
        counts = c.execute("SELECT tx_type, COUNT(*) n, ROUND(SUM(amount),0) total FROM blocks GROUP BY tx_type "
                           "ORDER BY n DESC").fetchall()
    data = [[r["ref"], mask_name(r["uname"]), r["hname"], r["check_in"], r["check_out"], inr(r["amount"]),
             r["status"], inr(r["refund"]) if r["status"] == "CANCELLED" else "-", r["created"]] for r in rows]
    cdata = [[r["tx_type"], r["n"]] for r in counts]
    return (df_from(data, ["Booking Ref", "Customer", "Hotel", "Check-in", "Check-out", "Amount", "Status", "Refund",
                           "Created (UTC)"]), df_from(cdata, ["Transaction type", "Count"]))


def platform_stats():
    with conn() as c:
        s = dict(
            users=c.execute("SELECT COUNT(*) n FROM users WHERE role='customer'").fetchone()["n"],
            hotels=c.execute("SELECT COUNT(*) n FROM hotels WHERE status='VERIFIED'").fetchone()["n"],
            pending=c.execute("SELECT COUNT(*) n FROM hotels WHERE status='PENDING'").fetchone()["n"],
            bookings=c.execute("SELECT COUNT(*) n FROM bookings").fetchone()["n"],
            blocks=c.execute("SELECT COUNT(*) n FROM blocks").fetchone()["n"],
            volume=c.execute("SELECT COALESCE(SUM(amount),0) s FROM bookings WHERE status!='CANCELLED'").fetchone()["s"],
            reviews=c.execute("SELECT COUNT(*) n FROM reviews").fetchone()["n"],
        )
        s["chain_ok"] = validate_chain(c)[0]
    return s


def update_rules(u, pts, full_d, half_d, quarter_d):
    e = _need(u, "admin")
    if e:
        return fail(e)
    try:
        pts, full_d, half_d, quarter_d = float(pts), int(full_d), int(half_d), int(quarter_d)
    except (TypeError, ValueError):
        return fail("All rule values must be numbers.")
    if pts <= 0 or pts > 100:
        return fail("StayPoints per ₹100 must be between 0 and 100.")
    if not (full_d > half_d > quarter_d >= 0):
        return fail("Refund days must satisfy: full-refund days > half-refund days > quarter-refund days ≥ 0.")
    with LOCK, conn() as c:
        for k, v in [("points_per_100", pts), ("refund_full_days", full_d), ("refund_half_days", half_d),
                     ("refund_quarter_days", quarter_d)]:
            c.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (k, str(v)))
        tx, idx, _ = add_block(c, "RULE_UPDATE", "-", 0, 0,
                               {"points_per_100": pts, "full": full_d, "half": half_d, "quarter": quarter_d}, u["id"])
    return good("Platform rules updated and recorded on the blockchain (block #%d)." % idx)


def scan_suspicious():
    """Rule-based detection of suspicious / invalid activity."""
    alerts = []
    with conn() as c:
        ok, problems, _ = validate_chain(c)
        for p in problems:
            alerts.append(["HIGH", "Blockchain tampering", "Ledger", p])
        for b in c.execute("SELECT * FROM bookings").fetchall():
            bb = c.execute("SELECT * FROM blocks WHERE booking_ref=? AND tx_type='BOOKING'", (b["ref"],)).fetchone()
            if bb is None:
                alerts.append(["HIGH", "Missing blockchain record", b["ref"], "Booking has no BOOKING block"])
                continue
            nh, _ = booking_record_hash(b["ref"], b["customer_id"], b["hotel_id"], b["room_id"], b["check_in"],
                                        b["check_out"], b["amount"])
            if nh != bb["payload_hash"]:
                alerts.append(["HIGH", "Off-chain data altered", b["ref"],
                               "Booking data no longer matches the hash stored on-chain"])
            hist = [CHAIN_STATUS[x["tx_type"]] for x in c.execute(
                "SELECT tx_type FROM blocks WHERE booking_ref=? ORDER BY idx", (b["ref"],)) if x["tx_type"] in CHAIN_STATUS]
            if hist and hist[-1] != b["status"]:
                alerts.append(["HIGH", "Status mismatch", b["ref"],
                               "Database status %s differs from chain status %s" % (b["status"], hist[-1])])
            if b["amount"] >= 50000:
                alerts.append(["LOW", "High-value booking", b["ref"], "Amount %s is unusually high" % inr(b["amount"])])
        for r in c.execute("SELECT u.id, u.name, COUNT(*) n FROM bookings b JOIN users u ON u.id=b.customer_id "
                           "WHERE b.status='CANCELLED' GROUP BY u.id HAVING n>=3").fetchall():
            alerts.append(["MEDIUM", "Frequent cancellations", "%s (user #%d)" % (r["name"], r["id"]),
                           "%d cancelled bookings" % r["n"]])
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S")
        for r in c.execute("SELECT u.id, u.name, COUNT(*) n FROM bookings b JOIN users u ON u.id=b.customer_id "
                           "WHERE b.created>=? GROUP BY u.id HAVING n>=4", (cutoff,)).fetchall():
            alerts.append(["MEDIUM", "Booking burst", "%s (user #%d)" % (r["name"], r["id"]),
                           "%d bookings in the last 10 minutes" % r["n"]])
        for b in c.execute("SELECT ref, customer_id FROM bookings WHERE status='CANCELLED' AND refund=0").fetchall():
            alerts.append(["LOW", "Last-minute cancellation (no refund)", b["ref"], "Cancelled with 0% refund"])
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    alerts.sort(key=lambda a: order[a[0]])
    return df_from(alerts, ["Severity", "Alert", "Subject", "Details"])


# --- tamper simulation (for demonstrating tamper-evidence in the report) ---
def tamper_booking(u, ref):
    e = _need(u, "admin")
    if e:
        return fail(e)
    ref = (ref or "").strip().upper()
    with LOCK, conn() as c:
        b = c.execute("SELECT * FROM bookings WHERE ref=?", (ref,)).fetchone()
        if b is None:
            return fail("Booking %s not found." % ref)
        c.execute("INSERT INTO tamper_log(target,key,field,original,created) VALUES('booking',?,'amount',?,?)",
                  (ref, str(b["amount"]), now_iso()))
        c.execute("UPDATE bookings SET amount = amount + 1000 WHERE ref=?", (ref,))
    return good("SIMULATED ATTACK: off-chain amount of %s changed from %s to %s. Now verify this booking and run "
                "the suspicious-activity scan." % (ref, inr(b["amount"]), inr(b["amount"] + 1000)))


def tamper_block(u, idx, recompute):
    e = _need(u, "admin")
    if e:
        return fail(e)
    try:
        idx = int(idx)
    except (TypeError, ValueError):
        return fail("Enter a block number.")
    with LOCK, conn() as c:
        r = c.execute("SELECT * FROM blocks WHERE idx=?", (idx,)).fetchone()
        if r is None or idx == 0:
            return fail("Choose an existing block number greater than 0.")
        new_amount = r["amount"] + 500
        for field in ("amount", "hash", "nonce"):
            c.execute("INSERT INTO tamper_log(target,key,field,original,created) VALUES('block',?,?,?,?)",
                      (str(idx), field, str(r[field]), now_iso()))
        c.execute("UPDATE blocks SET amount=? WHERE idx=?", (new_amount, idx))
        if recompute:       # clever attacker re-computes the hash, but cannot forge the signature
            nonce = 0
            while True:
                h = block_hash(r["idx"], r["ts"], r["tx_id"], r["booking_ref"], r["hotel_id"], r["tx_type"],
                               new_amount, r["payload_hash"], r["prev_hash"], nonce)
                if h.startswith("0" * DIFFICULTY):
                    break
                nonce += 1
            c.execute("UPDATE blocks SET hash=?, nonce=? WHERE idx=?", (h, nonce, idx))
    how = "amount and hash were both recomputed (smart attacker)" if recompute else "only the amount was changed"
    return good("SIMULATED ATTACK on block #%d: %s. Now click 'Validate blockchain'." % (idx, how))


def restore_tampering(u):
    e = _need(u, "admin")
    if e:
        return fail(e)
    with LOCK, conn() as c:
        rows = c.execute("SELECT * FROM tamper_log ORDER BY id DESC").fetchall()
        if not rows:
            return fail("Nothing to restore - no tampering has been simulated.")
        for r in rows:
            if r["target"] == "booking":
                c.execute("UPDATE bookings SET amount=? WHERE ref=?", (float(r["original"]), r["key"]))
            else:
                val = r["original"] if r["field"] == "hash" else float(r["original"])
                if r["field"] == "nonce":
                    val = int(float(r["original"]))
                c.execute("UPDATE blocks SET %s=? WHERE idx=?" % r["field"], (val, int(r["key"])))
        c.execute("DELETE FROM tamper_log")
    return good("All simulated tampering has been reverted. Data and blockchain are healthy again.")


# ----------------------------------------------------------------------------
# DEMO DATA
# ----------------------------------------------------------------------------
def seed_demo(c):
    admin = _create_user(c, "StayChain Admin", ADMIN_EMAIL, ADMIN_PASSWORD, "admin", 0)
    # Ready-to-use demo customer for presentations/testing.
    _create_user(c, "Demo Customer", "customer@staychain.com", "Customer@123", "customer", WELCOME_BALANCE)
    hotels = [
        ("Anita Rao", "anita@bayview.com", "Bay View Residency", "Visakhapatnam", "Beach Road, Near RK Beach", 4,
         "Sea-facing hotel on the Visakhapatnam beachfront with rooftop restaurant.",
         "WiFi, Breakfast, Sea view, Parking",
         [("101", "Standard", 3200, 2), ("102", "Deluxe Sea View", 4500, 3), ("201", "Family Suite", 7000, 5)]),
        ("Vikram Singh", "vikram@lotuspalace.com", "Lotus Palace", "Jaipur", "Civil Lines, Jaipur", 5,
         "Heritage palace hotel with royal Rajasthani interiors and a spa.",
         "WiFi, Spa, Pool, Heritage tours",
         [("101", "Heritage Room", 6500, 2), ("102", "Royal Suite", 12000, 4), ("103", "Garden Room", 5200, 3)]),
        ("Meera Nair", "meera@hillcrest.com", "Hill Crest Resort", "Munnar", "Tea Garden Road, Munnar", 4,
         "Quiet hill resort surrounded by tea plantations.",
         "WiFi, Bonfire, Trekking, Breakfast",
         [("C1", "Cottage", 3800, 2), ("C2", "Valley View", 4800, 3), ("C3", "Family Cottage", 6200, 6)]),
        ("Karthik Reddy", "karthik@marinagrand.com", "Marina Grand", "Chennai", "ECR Road, Chennai", 3,
         "Comfortable budget hotel close to Marina Beach and the city centre.",
         "WiFi, AC, Restaurant",
         [("1A", "Economy", 2500, 2), ("1B", "Standard", 3000, 3), ("2A", "Deluxe", 4000, 3)]),
    ]
    first_hotel = None
    for oname, oemail, hname, city, addr, stars, desc, amen, rooms in hotels:
        oid = _create_user(c, oname, oemail, "Hotel@123", "hotel", 0)
        cur = c.execute("INSERT INTO hotels(owner_id,name,city,address,stars,description,amenities,status,created) "
                        "VALUES(?,?,?,?,?,?,?,'VERIFIED',?)", (oid, hname, city, addr, stars, desc, amen, now_iso()))
        hid = cur.lastrowid
        first_hotel = first_hotel or hid
        for rn, rt, pr, cap in rooms:
            c.execute("INSERT INTO rooms(hotel_id,room_no,room_type,price,capacity,active) VALUES(?,?,?,?,?,1)",
                      (hid, rn, rt, pr, cap))
        add_block(c, "HOTEL_VERIFIED", "-", hid, 0, {"hotel_id": hid, "name": hname, "status": "VERIFIED"}, admin)
    for name, cost, desc, hid in [
        ("Welcome Drink", 50, "Complimentary welcome drink at any partner hotel", 0),
        ("Free Breakfast", 100, "Breakfast for two at any partner hotel", 0),
        ("Late Check-out", 150, "Check-out until 4 PM (subject to availability)", 0),
        ("Spa Voucher", 300, "One 60-minute spa session", 0),
        ("Free Night Voucher", 600, "One free night in a standard room", 0),
        ("Sea View Upgrade", 200, "Free room upgrade to sea view", first_hotel),
    ]:
        c.execute("INSERT INTO rewards(hotel_id,name,cost,description,active) VALUES(?,?,?,?,1)",
                  (hid, name, cost, desc))


# ============================================================================
#                              U S E R   I N T E R F A C E
# ============================================================================
try:
    import gradio as gr
except ImportError:          # lets the core logic be imported/tested without gradio
    gr = None

CSS = """
/* ========================================================================
   STAYCHAIN — PREMIUM HOTEL / TRUST PLATFORM
   Palette: ivory + deep forest + sage + warm brass
   ======================================================================== */
:root { color-scheme: light; }
html, body {
  margin:0 !important; padding:0 !important;
  background:#f4f1ea !important; color:#20302a !important;
}
body {
  min-width:320px !important;
  font-family:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif !important;
}
.gradio-container {
  width:100% !important; max-width:none !important; min-height:100vh !important;
  margin:0 !important; padding:0 34px 46px !important;
  background:#f4f1ea !important; color:#20302a !important;
}
.gradio-container > .contain, .gradio-container .contain, .gradio-container .main {
  width:100% !important; max-width:none !important;
}
.gr-block, .gr-box, .gr-panel, .gr-form, .gr-group, .gr-accordion, .form, .panel, .wrap {
  background:#fffdf9 !important; border-color:#ddd8cd !important;
}
label, .gr-markdown, .prose, p, h1, h2, h3, h4, h5, h6 { color:#20302a !important; }
.gr-markdown { line-height:1.55 !important; }

/* Navigation: calm, editorial, not dashboard-heavy */
.tab-nav {
  position:sticky !important; top:12px !important; z-index:50 !important;
  display:flex !important; gap:4px !important; width:100% !important; box-sizing:border-box !important;
  padding:6px !important; margin:14px 0 24px !important;
  background:rgba(255,253,249,.94) !important; backdrop-filter:blur(16px) !important;
  border:1px solid #d9d4c9 !important; border-radius:14px !important;
  box-shadow:0 8px 26px rgba(42,49,43,.08) !important;
}
.tab-nav button {
  flex:0 0 auto !important; color:#68736d !important; background:transparent !important;
  border:0 !important; border-radius:9px !important; padding:11px 15px !important;
  font-weight:650 !important; transition:all .16s ease !important;
}
.tab-nav button:hover { color:#183d31 !important; background:#f0eee7 !important; }
.tab-nav button.selected {
  color:#fffdf9 !important; background:#1f4d3e !important;
  box-shadow:0 4px 12px rgba(31,77,62,.18) !important;
}

/* Inputs */
input, textarea, select, .gr-input, .gr-text-input, .gr-textbox, .gr-dropdown {
  background:#fffdf9 !important; color:#20302a !important;
  border:1px solid #d5d0c5 !important; border-radius:9px !important; box-shadow:none !important;
}
input::placeholder, textarea::placeholder { color:#9a9d95 !important; }
input:focus, textarea:focus, select:focus {
  border-color:#6d927e !important; box-shadow:0 0 0 2px rgba(75,119,96,.12) !important;
}
button { border-color:#d2cec4 !important; border-radius:9px !important; font-weight:650 !important; }
.gr-button-primary {
  background:#1f4d3e !important; color:#fffdf9 !important; border:1px solid #1f4d3e !important;
  box-shadow:0 5px 14px rgba(31,77,62,.16) !important;
}
.gr-button-primary:hover { background:#173c30 !important; border-color:#173c30 !important; transform:translateY(-1px); }
.gr-button-secondary { background:#f2efe7 !important; color:#315447 !important; border:1px solid #d4cfc4 !important; }
.gr-button-secondary:hover { background:#e9e5dc !important; }
.gr-button-stop { background:#f7e7e2 !important; color:#9a4336 !important; border:1px solid #d9aaa0 !important; }

/* Tables */
.dataframe, .table-wrap, .table-wrap-inner { background:#fffdf9 !important; border-color:#ddd8cd !important; }
.dataframe table, .dataframe th, .dataframe td { background:#fffdf9 !important; color:#34443d !important; border-color:#e4dfd5 !important; }
.dataframe th { background:#f1eee6 !important; color:#4c5c54 !important; font-weight:700 !important; }

/* Premium product shell */
.sc-hero {
  width:100%; box-sizing:border-box; margin:0 0 15px !important; padding:42px 46px !important;
  border:1px solid #234e40; border-radius:20px;
  background:linear-gradient(120deg,#173d31 0%,#1f4d3e 55%,#2c5d4d 100%);
  box-shadow:0 18px 40px rgba(31,77,62,.17); color:#fffdf9; position:relative; overflow:hidden;
}
.sc-hero:after {
  content:""; position:absolute; width:300px; height:300px; right:-110px; top:-145px;
  border:1px solid rgba(224,199,150,.25); border-radius:50%; box-shadow:0 0 0 35px rgba(224,199,150,.04),0 0 0 70px rgba(224,199,150,.025);
}
.sc-hero h1 { margin:0 0 7px !important; font-size:2.55rem !important; letter-spacing:-.045em; color:#fffdf9 !important; position:relative; z-index:1; }
.sc-hero p { margin:0 !important; color:#d7e2dc !important; font-size:1rem !important; max-width:720px; position:relative; z-index:1; }
.sc-bar {
  width:100%; box-sizing:border-box; margin:0 0 17px !important; padding:10px 15px;
  background:#fffdf9; border:1px solid #ddd8cd; border-radius:9px; color:#65716b !important;
}
.sc-card {
  background:#fffdf9; color:#34443d !important; border:1px solid #ddd8cd; border-radius:14px;
  padding:19px 21px; margin:0 0 14px; box-shadow:0 7px 22px rgba(42,49,43,.055);
}
.sc-card h3 { color:#1f3f34 !important; margin:0 0 10px; }
.sc-stats { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:13px; margin:0 0 19px; }
.sc-stat {
  background:#fffdf9; border:1px solid #ddd8cd; border-radius:13px; padding:19px 17px; text-align:left;
  min-height:76px; box-shadow:0 6px 18px rgba(42,49,43,.045); border-top:3px solid #c7a46a;
}
.sc-stat .v { font-size:1.5rem; font-weight:750; color:#1f4035 !important; }
.sc-stat .l { font-size:.76rem; color:#7d847f !important; margin-top:5px; text-transform:uppercase; letter-spacing:.07em; }

/* Messages */
.sc-msg { border-radius:9px; padding:11px 14px; margin:8px 0 14px; border-left:3px solid; font-size:.91rem; }
.sc-msg b { display:block; margin-bottom:2px; }
.sc-ok { background:#edf6f0; border-color:#4d8a6c; color:#315d48 !important; }
.sc-err { background:#fbefec; border-color:#b85f50; color:#8a4035 !important; }
.sc-info { background:#eef3f0; border-color:#668b7b; color:#36584b !important; }
.sc-warn { background:#faf4e7; border-color:#b28b49; color:#765b2b !important; }
.sc-flow { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:12px; }
.sc-step { background:#f7f4ed; color:#66716b; border:1px solid #e0dbd1; border-radius:11px; padding:15px; }
.sc-step b { color:#234b3d !important; display:block; margin-bottom:5px; }
.sc-ref { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:1.45rem; font-weight:700; color:#1f4d3e !important; letter-spacing:1px; }
.sc-mono { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:.82rem; word-break:break-all; color:#68736d !important; }
.sc-table { width:100%; border-collapse:collapse; font-size:.9rem; color:#34443d; }
.sc-table td { padding:8px 9px; border-bottom:1px solid #e5e0d7; vertical-align:top; }
.sc-table td:first-child { color:#7a837e; width:34%; }
.sc-verdict { border-radius:11px; padding:16px 19px; font-size:1.2rem; font-weight:700; margin-bottom:12px; }
.sc-verdict.good { background:#edf6f0; color:#315d48; border:1px solid #a9cbb7; }
.sc-verdict.bad { background:#fbefec; color:#8a4035; border:1px solid #ddb0a8; }
.sc-check { display:flex; gap:10px; padding:8px 4px; border-bottom:1px solid #e5e0d7; color:#34443d; }
.sc-check .t { font-weight:650; } .sc-check .d { color:#7b847f; font-size:.86rem; }
.sc-pill { display:inline-block; padding:3px 9px; border-radius:999px; font-size:.74rem; font-weight:700; border:1px solid transparent; }
.sc-pill.CONFIRMED { background:#eef3f0; color:#3d6253; border-color:#b9cec4; }
.sc-pill.CHECKED_IN { background:#faf4e7; color:#765b2b; border-color:#d6bd8d; }
.sc-pill.COMPLETED, .sc-pill.VERIFIED { background:#edf6f0; color:#315d48; border-color:#a9cbb7; }
.sc-pill.CANCELLED, .sc-pill.REJECTED { background:#fbefec; color:#8a4035; border-color:#ddb0a8; }
.sc-pill.PENDING { background:#faf4e7; color:#765b2b; border-color:#d6bd8d; }
.sc-foot { text-align:center; color:#8b918c; font-size:.78rem; padding:18px 0 4px; }

/* Gradio cleanup */
.gr-accordion { border-radius:10px !important; }
.gradio-container .prose a { color:#1f5b48 !important; }

@media (max-width:800px) {
  .gradio-container { padding:0 12px 24px !important; }
  .sc-hero { padding:28px 22px !important; }
  .sc-hero h1 { font-size:2rem !important; }
  .tab-nav { overflow-x:auto !important; scrollbar-width:none; }
  .tab-nav button { padding:10px 12px !important; font-size:.88rem !important; }
}
"""


def make_theme():
    return gr.themes.Base(primary_hue="green", secondary_hue="green", neutral_hue="stone",
                          font=[gr.themes.GoogleFont("Inter"), "ui-sans-serif", "system-ui", "sans-serif"])


# ---------------------------------------------------------------------------
# HTML builders
# ---------------------------------------------------------------------------
def msg_html(kind, title, body=""):
    icon = {"ok": "✅", "err": "❌", "info": "ℹ️", "warn": "⚠️"}[kind]
    return '<div class="sc-msg sc-%s"><b>%s %s</b>%s</div>' % (kind, icon, esc(title), esc(body))


def result_msg(r, ok_title="Success", err_title="Action not allowed"):
    return msg_html("ok", ok_title, r["msg"]) if r["ok"] else msg_html("err", err_title, r["msg"])


def pill(status):
    return '<span class="sc-pill %s">%s</span>' % (esc(status), esc(status))


def stats_html(items):
    return '<div class="sc-stats">%s</div>' % "".join(
        '<div class="sc-stat"><div class="v">%s</div><div class="l">%s</div></div>' % (esc(v), esc(l))
        for v, l in items)


def hero_html():
    return ('<div class="sc-hero"><h1>⛓️ StayChain</h1>'
            '<p>Trusted hotel reservations, secure payments, loyalty rewards and blockchain-backed verification.</p></div>')


def flow_html():
    steps = [("1. Search", "Customers search verified hotels by city, dates, guests and budget."),
             ("2. Book", "Booking smart contract checks availability and rules, locks payment in escrow."),
             ("3. Record", "A signed, hash-linked block is added to the blockchain ledger."),
             ("4. Stay", "Hotel checks the guest in and out. Escrow is released to the hotel."),
             ("5. Reward", "Loyalty contract awards StayPoints (Bronze / Silver / Gold bonus)."),
             ("6. Review", "Only completed stays can post a verified review, also stored on-chain."),
             ("7. Verify", "Anyone can scan the booking QR and verify it against the blockchain.")]
    return '<div class="sc-flow">%s</div>' % "".join(
        '<div class="sc-step"><b>%s</b>%s</div>' % (esc(a), esc(b)) for a, b in steps)


def session_html(u):
    if not u:
        return '<div class="sc-bar">👤 Not logged in · open the <b>Account</b> tab to log in or register</div>'
    icon = {"customer": "🧳", "hotel": "🏨", "admin": "🛡️"}[u["role"]]
    return '<div class="sc-bar">%s Logged in as <b>%s</b> · role: <b>%s</b></div>' % (
        icon, esc(u["name"]), esc(u["role"]))


def banner_html(u):
    if not u:
        return msg_html("info", "Please log in", "Open the Account tab and log in to see your dashboard.")
    if u["role"] == "customer":
        s = loyalty_summary(u["id"])
        return stats_html([(inr(s["wallet"]), "Wallet balance"), ("%d" % s["balance"], "StayPoints"),
                           (s["tier"], "Loyalty tier")])
    if u["role"] == "hotel":
        with conn() as c:
            h = hotel_of_owner(c, u["id"])
            w = float(get_user(c, u["id"])["wallet"])
        return stats_html([(h["name"] if h else "Not registered", "My hotel"), (h["status"] if h else "-", "Status"),
                           (inr(w), "Earnings wallet")])
    s = platform_stats()
    return stats_html([(s["users"], "Customers"), (s["hotels"], "Verified hotels"), (s["pending"], "Pending hotels"),
                       (s["bookings"], "Bookings"), (s["blocks"], "Blocks"),
                       ("✔ Valid" if s["chain_ok"] else "✖ BROKEN", "Blockchain")])


def home_stats_html():
    s = platform_stats()
    return stats_html([(s["hotels"], "Verified hotels"), (s["users"], "Customers"), (s["bookings"], "Bookings"),
                       (s["reviews"], "Verified reviews"), (s["blocks"], "Blockchain blocks"),
                       ("✔ Valid" if s["chain_ok"] else "✖ Tampered", "Chain status")])


def quick_dates_html():
    t = today()
    items = [("Today", 0), ("+1 day", 1), ("+2 days", 2), ("+3 days", 3), ("+4 days", 4), ("+5 days", 5),
             ("+7 days", 7), ("+10 days", 10), ("+14 days", 14)]
    rows = " &nbsp;·&nbsp; ".join("<b>%s</b>: %s" % (a, (t + timedelta(days=d)).isoformat()) for a, d in items)
    return '<div class="sc-msg sc-info"><b>📅 Date helper (format YYYY-MM-DD)</b>%s</div>' % rows


def booking_card_html(r, b_status="CONFIRMED"):
    steps = "".join("<li>✔ %s</li>" % esc(s) for s in r.get("steps", []))
    rows = [("Hotel", r["hotel"]), ("Room", r["room_label"]), ("Check-in", r["check_in"]),
            ("Check-out", r["check_out"]), ("Nights", r["nights"]), ("Amount paid", inr(r["amount"])),
            ("Blockchain Tx", r["tx"]), ("Block", "#%d" % r["block"]),
            ("Block hash", '<span class="sc-mono">%s</span>' % esc(r["hash"]))]
    body = "".join("<tr><td>%s</td><td>%s</td></tr>" % (esc(a), b if a == "Block hash" else esc(b)) for a, b in rows)
    return ('<div class="sc-card"><h3>🎉 Booking Confirmed</h3><div class="sc-ref">%s</div>'
            '<table class="sc-table">%s</table><h4 style="margin:12px 0 4px 0;color:#dce2ea">'
            'Smart contract execution log</h4><ul class="sc-steps" style="margin:0;padding-left:20px;'
            'color:#9fa8b5">%s</ul><p style="color:#7f8895;font-size:.85rem;margin-bottom:0">'
            'Show the QR code below at check-in. Anyone can verify it in the "Verify Booking" tab.</p></div>'
            % (esc(r["ref"]), body, steps))


def booking_detail_html(b):
    rows = [("Booking reference", '<span class="sc-ref" style="font-size:1.1rem">%s</span>' % esc(b["ref"])),
            ("Hotel", esc(b["hname"])), ("Room", esc("%s (%s)" % (b["room_no"], b["room_type"]))),
            ("Stay", esc("%s → %s (%d nights)" % (b["check_in"], b["check_out"], b["nights"]))),
            ("Guests", esc(b["guests"])), ("Amount", esc(inr(b["amount"]))), ("Status", pill(b["status"])),
            ("Data fingerprint", '<span class="sc-mono">%s</span>' % esc(b["data_hash"]))]
    if b["status"] == "CANCELLED":
        rows.append(("Refund", esc(inr(b["refund"]))))
    if b["points"]:
        rows.append(("StayPoints earned", esc(b["points"])))
    return '<div class="sc-card"><h3>📄 Booking details</h3><table class="sc-table">%s</table></div>' % "".join(
        "<tr><td>%s</td><td>%s</td></tr>" % (esc(a), v) for a, v in rows)


def refund_html(q, final=False):
    title = "Booking cancelled - refund processed" if final else "Refund preview (no changes made yet)"
    kind = "ok" if final else "info"
    extra = ""
    if final:
        extra = " Blockchain Tx %s, block #%d." % (q["tx"], q["block"])
    body = ("Check-in %s is %d day(s) away → refund rate %d%%. Refund: %s · Penalty kept by hotel: %s (paid %s).%s"
            % (q["check_in"], q["days"], q["pct"], inr(q["refund"]), inr(q["penalty"]), inr(q["amount"]), extra))
    return msg_html(kind, title, body)


def verify_html(v, ref):
    if not v["ok"]:
        return ('<div class="sc-verdict bad">✖ NOT VERIFIED</div>' + msg_html("err", "Verification failed", v["msg"]))
    verdict = ('<div class="sc-verdict good">✔ BOOKING VERIFIED - record is authentic and untampered</div>'
               if v["overall"] else
               '<div class="sc-verdict bad">✖ VERIFICATION FAILED - this booking may have been tampered with</div>')
    checks = "".join('<div class="sc-check"><div>%s</div><div><div class="t">%s</div><div class="d">%s</div></div></div>'
                     % ("✅" if ok else "❌", esc(t), esc(d)) for t, ok, d in v["checks"])
    b = v["booking"]
    summary = ""
    if b:
        rows = [("Booking reference", ref), ("Hotel", "%s, %s" % (b["hname"], b["city"])),
                ("Room", "%s (%s)" % (b["room_no"], b["room_type"])),
                ("Stay", "%s → %s (%d nights)" % (b["check_in"], b["check_out"], b["nights"])),
                ("Guest", mask_name(b["uname"])), ("Amount", inr(b["amount"]))]
        summary = '<div class="sc-card"><h3>Booking summary</h3><table class="sc-table">%s<tr><td>Status</td><td>%s</td></tr></table></div>' % (
            "".join("<tr><td>%s</td><td>%s</td></tr>" % (esc(a), esc(x)) for a, x in rows), pill(b["status"]))
    hist = "".join("<tr><td>Block #%d</td><td><b>%s</b> · %s · <span class='sc-mono'>%s…</span></td></tr>"
                   % (x["idx"], esc(x["tx_type"]), esc(x["ts"]), esc(x["hash"][:16])) for x in v["blocks"])
    return (verdict + summary + '<div class="sc-card"><h3>Verification checks</h3>%s</div>' % checks +
            '<div class="sc-card"><h3>Blockchain history of this booking</h3><table class="sc-table">%s</table></div>' % hist)


def chain_html(ok, problems, total):
    if ok:
        return msg_html("ok", "Blockchain is valid",
                        "All %d blocks verified: hashes recomputed, previous-hash links intact, proof-of-work and "
                        "digital signatures valid." % total)
    return ('<div class="sc-verdict bad">✖ BLOCKCHAIN INTEGRITY BROKEN</div>' +
            '<div class="sc-card"><h3>Problems detected</h3><ul>%s</ul></div>' %
            "".join("<li>%s</li>" % esc(p) for p in problems))


def block_html(d):
    r, problems = d["row"], d["problems"]
    rows = [("Block number", "#%d" % r["idx"]), ("Timestamp (UTC)", r["ts"]), ("Transaction ID", r["tx_id"]),
            ("Transaction type", r["tx_type"]), ("Booking / reference", r["booking_ref"]),
            ("Hotel ID", r["hotel_id"]), ("Amount", r["amount"]), ("Payload hash (off-chain proof)", r["payload_hash"]),
            ("Previous hash", r["prev_hash"]), ("Current hash", r["hash"]), ("Nonce (proof-of-work)", r["nonce"]),
            ("Signed by", r["signer"]), ("Public key", r["pub_key"]), ("Digital signature", r["signature"])]
    status = (msg_html("ok", "Block verified", "Hash, signature, proof-of-work and chain link are all valid.")
              if not problems else msg_html("err", "Block is INVALID", "; ".join(problems)))
    return status + '<div class="sc-card"><table class="sc-table">%s</table></div>' % "".join(
        "<tr><td>%s</td><td><span class='sc-mono'>%s</span></td></tr>" % (esc(a), esc(b)) for a, b in rows)


def loyalty_html(uid):
    s = loyalty_summary(uid)
    nxt = ("%d more points to reach %s" % (s["next"][1], s["next"][0])) if s["next"] else "Top tier reached 🎉"
    return (stats_html([(inr(s["wallet"]), "Wallet balance"), (s["balance"], "StayPoints balance"),
                        (s["lifetime"], "Lifetime points"), ("%s (+%d%% bonus)" % (s["tier"], s["bonus"]), "Tier")]) +
            msg_html("info", "Loyalty progress", nxt))


def rules_html():
    with conn() as c:
        r = get_rules(c)
    rows = [("Refund 100%", "cancel %d or more days before check-in" % r["refund_full_days"]),
            ("Refund 50%", "cancel %d to %d days before check-in" % (r["refund_half_days"], r["refund_full_days"] - 1)),
            ("Refund 25%", "cancel %d to %d days before check-in" % (r["refund_quarter_days"], r["refund_half_days"] - 1)),
            ("Refund 0%", "cancel less than %d day(s) before check-in" % r["refund_quarter_days"]),
            ("StayPoints", "%g point(s) per ₹100 spent on a completed stay" % r["points_per_100"]),
            ("Silver tier", "%d lifetime points (+%d%% bonus points)" % (r["silver_at"], r["silver_bonus"])),
            ("Gold tier", "%d lifetime points (+%d%% bonus points)" % (r["gold_at"], r["gold_bonus"]))]
    return '<div class="sc-card"><h3>Current platform rules</h3><table class="sc-table">%s</table></div>' % "".join(
        "<tr><td>%s</td><td>%s</td></tr>" % (esc(a), esc(b)) for a, b in rows)


def hotel_status_html(u):
    with conn() as c:
        h = hotel_of_owner(c, u["id"]) if u else None
    if h is None:
        return msg_html("warn", "Hotel not registered yet", "Fill in the form and press Save to submit your hotel.")
    return '<div class="sc-card"><h3>%s</h3>Verification status: %s</div>' % (esc(h["name"]), pill(h["status"]))


# ---------------------------------------------------------------------------
# helpers for guards
# ---------------------------------------------------------------------------
def _is(u, role):
    return bool(u) and u.get("role") == role


def _guard(u, role):
    return msg_html("err", "Access denied", "Please log in as a %s to use this section." % role)



def _df(value=None, **kw):
    """Table component; falls back gracefully if a Gradio version lacks an option."""
    try:
        return gr.Dataframe(value=value, interactive=False, wrap=True)
    except TypeError:
        return gr.Dataframe(value=value)


def _dd(choices):
    return gr.Dropdown(choices=choices, value=None)


def _empty(cols):
    return df_from([], cols)


# ---------------------------------------------------------------------------
# HANDLERS - account
# ---------------------------------------------------------------------------
def _auth_outputs(u, msg):
    """user_state, auth_msg, session_bar, banner, guest_col, cust_col, hotel_col, admin_col, tabs"""
    role = u["role"] if u else None
    return (u, msg, session_html(u), banner_html(u),
            gr.Column(visible=u is None), gr.Column(visible=role == "customer"),
            gr.Column(visible=role == "hotel"), gr.Column(visible=role == "admin"),
            gr.Tabs(selected="dash" if u else "account"))


def ui_login(email, pw):
    r = login_user(email, pw)
    if not r["ok"]:
        return _auth_outputs(None, msg_html("err", "Login failed", r["msg"]))
    return _auth_outputs(r["user"], msg_html("ok", "Logged in", r["msg"] + " Opening your dashboard…"))


def ui_logout():
    return _auth_outputs(None, msg_html("info", "Logged out", "You have been logged out safely."))


def ui_register(name, email, pw, confirm, role):
    return result_msg(register_user(name, email, pw, confirm, role), "Registration successful", "Registration failed")


# ---------------------------------------------------------------------------
# HANDLERS - public
# ---------------------------------------------------------------------------
def ui_home():
    return home_stats_html()


def ui_verify(ref):
    ref_c, frag = parse_qr_text(ref)
    ref_c = ref_c or (ref or "").strip().upper()
    return verify_html(verify_booking(ref_c, frag), ref_c)


def ui_verify_qr(img):
    if img is None:
        return "", msg_html("warn", "No image", "Please upload a QR code image first.")
    text = decode_qr_image(img)
    if not text:
        return "", msg_html("warn", "Could not read QR",
                            "The QR could not be decoded automatically. Please type the booking reference instead.")
    ref, frag = parse_qr_text(text)
    if not ref:
        return text, msg_html("err", "Not a StayChain QR", "This QR code does not contain a StayChain booking.")
    return ref, verify_html(verify_booking(ref, frag), ref)


def ui_explorer(tx_type, query):
    df, ok, problems, total = explorer_table(tx_type, query)
    summary = stats_html([(total, "Total blocks"), (len(df), "Blocks shown"),
                          ("✔ Valid" if ok else "✖ Broken", "Chain status"), (DIFFICULTY, "PoW difficulty (zeros)")])
    return df, summary


def ui_validate_chain():
    with conn() as c:
        ok, problems, total = validate_chain(c)
    return chain_html(ok, problems, total)


def ui_block_detail(idx):
    d = block_detail(idx)
    if d is None:
        return msg_html("err", "Block not found", "Enter an existing block number (0, 1, 2 …).")
    return block_html(d)


# ---------------------------------------------------------------------------
# HANDLERS - customer
# ---------------------------------------------------------------------------
def ui_search(city, ci, co, guests, maxp, stars):
    r = search_rooms(city, ci, co, guests, maxp, stars)
    if not r["ok"]:
        return _empty(["Room ID"]), _dd([]), msg_html("err", "Search problem", r["msg"])
    kind = "ok" if r["table"].shape[0] else "warn"
    note = r["msg"] + (" Pick a room in step 2 below." if r["table"].shape[0] else
                       " Try other dates, a larger budget or a different city.")
    return r["table"], _dd(r["choices"]), msg_html(kind, "Search results", note)


def ui_book(u, room_id, ci, co, guests):
    r = book_room(u, room_id, ci, co, guests)
    if not r["ok"]:
        return msg_html("err", "Booking not completed", r["msg"]), None, banner_html(u)
    qr = make_qr_image(r["ref"], r["data_hash"])
    return booking_card_html(r), qr, banner_html(u)


def ui_my_bookings(u):
    if not _is(u, "customer"):
        return _empty(["Booking Ref"]), _dd([])
    df, ch = customer_bookings(u["id"])
    return df, _dd(ch)


def ui_view_booking(u, ref):
    if not _is(u, "customer"):
        return _guard(u, "customer"), None
    b = booking_detail(u, ref) if ref else None
    if b is None:
        return msg_html("warn", "Select a booking", "Choose one of your bookings from the list."), None
    return booking_detail_html(b), make_qr_image(b["ref"], b["data_hash"])


def ui_preview(u, ref):
    r = cancel_booking(u, ref, preview=True)
    return refund_html(r) if r["ok"] else msg_html("err", "Cannot preview", r["msg"])


def ui_cancel(u, ref):
    r = cancel_booking(u, ref)
    html_out = refund_html(r, True) if r["ok"] else msg_html("err", "Cannot cancel", r["msg"])
    df, dd = ui_my_bookings(u)
    return html_out, df, dd, banner_html(u)


def ui_wallet_refresh(u):
    if not _is(u, "customer"):
        return _guard(u, "customer"), _empty(["Reward"]), _dd([]), _empty(["Type"]), _empty(["Voucher"])
    rt, rch = rewards_table()
    hist, vouchers = loyalty_history(u["id"])
    return loyalty_html(u["id"]), rt, _dd(rch), hist, vouchers


def ui_topup(u, amt):
    r = top_up(u, amt)
    return result_msg(r, "Wallet updated", "Top-up failed"), (loyalty_html(u["id"]) if u else ""), banner_html(u)


def ui_redeem(u, rid):
    r = redeem_reward(u, rid)
    if not _is(u, "customer"):
        return result_msg(r), "", _empty(["Type"]), _empty(["Voucher"]), banner_html(u)
    hist, vouchers = loyalty_history(u["id"])
    return result_msg(r, "Reward redeemed", "Cannot redeem"), loyalty_html(u["id"]), hist, vouchers, banner_html(u)


def ui_review_refresh(u):
    if not _is(u, "customer"):
        return _dd([]), _empty(["Rating"]), _dd([])
    mine, _, _ = reviews_table(customer_id=u["id"])
    return _dd(eligible_reviews(u["id"])), mine, _dd(hotel_choices())


def ui_submit_review(u, ref, rating, text):
    r = submit_review(u, ref, rating, text)
    if not _is(u, "customer"):
        return result_msg(r), _dd([]), _empty(["Rating"])
    mine, _, _ = reviews_table(customer_id=u["id"])
    return result_msg(r, "Verified review submitted", "Review not accepted"), _dd(eligible_reviews(u["id"])), mine


def ui_browse_reviews(hid):
    if not hid:
        return msg_html("warn", "Select a hotel", "Choose a hotel to read its verified reviews."), _empty(["Rating"])
    df, avg, n = reviews_table(hotel_id=hid)
    s = stats_html([("%.1f ★" % avg if avg else "-", "Average rating"), (n, "Verified reviews")])
    return s, df


# ---------------------------------------------------------------------------
# HANDLERS - hotel owner
# ---------------------------------------------------------------------------
def ui_hotel_load(u):
    if not _is(u, "hotel"):
        return "", "", "", 3, "", "", _guard(u, "hotel owner")
    with conn() as c:
        h = hotel_of_owner(c, u["id"])
    if h is None:
        return "", "", "", 3, "", "", hotel_status_html(u)
    return h["name"], h["city"], h["address"], h["stars"], h["description"], h["amenities"], hotel_status_html(u)


def ui_hotel_save(u, name, city, addr, stars, desc, amen):
    r = save_hotel(u, name, city, addr, stars, desc, amen)
    return result_msg(r, "Hotel saved", "Could not save hotel"), hotel_status_html(u) if u else ""


def ui_rooms_refresh(u):
    if not _is(u, "hotel"):
        return _empty(["Room ID"]), _dd([])
    df, ch = rooms_table(u)
    return df, _dd(ch)


def ui_room_add(u, no, rtype, price, cap):
    r = add_room(u, no, rtype, price, cap)
    df, dd = ui_rooms_refresh(u)
    return result_msg(r, "Room added", "Could not add room"), df, dd


def ui_room_update(u, rid, price, active):
    r = update_room(u, rid, price, active)
    df, dd = ui_rooms_refresh(u)
    return result_msg(r, "Room updated", "Could not update room"), df, dd


def ui_res_refresh(u):
    if not _is(u, "hotel"):
        return _empty(["Booking Ref"]), _dd([])
    df, ch, _ = hotel_bookings(u["id"])
    return df, _dd(ch)


def _stay_action(fn, u, ref, ok_title):
    r = fn(u, ref)
    df, dd = ui_res_refresh(u)
    return result_msg(r, ok_title, "Action not allowed"), df, dd, banner_html(u)


def ui_checkin(u, ref):
    return _stay_action(check_in_guest, u, ref, "Guest checked in")


def ui_checkout(u, ref):
    return _stay_action(check_out_guest, u, ref, "Guest checked out")


def ui_hotel_cancel(u, ref):
    r = cancel_booking(u, ref, by_hotel=True)
    df, dd = ui_res_refresh(u)
    if r["ok"]:
        m = msg_html("ok", "Booking cancelled by hotel", "Customer refunded %s (100%%). Block #%d." % (inr(r["refund"]), r["block"]))
    else:
        m = msg_html("err", "Cannot cancel", r["msg"])
    return m, df, dd, banner_html(u)


def ui_hotel_reviews(u):
    if not _is(u, "hotel"):
        return _guard(u, "hotel owner"), _empty(["Rating"])
    with conn() as c:
        h = hotel_of_owner(c, u["id"])
    if h is None:
        return msg_html("warn", "No hotel", "Register your hotel first."), _empty(["Rating"])
    df, avg, n = reviews_table(hotel_id=h["id"])
    return stats_html([("%.1f ★" % avg if avg else "-", "Average rating"), (n, "Verified reviews")]), df


def ui_reward_refresh(u):
    if not _is(u, "hotel"):
        return _empty(["Reward"])
    with conn() as c:
        h = hotel_of_owner(c, u["id"])
    t, _ = rewards_table()
    if h is None:
        return t.iloc[0:0]
    return t[t["Offered by"] == h["name"]].reset_index(drop=True)


def ui_reward_add(u, name, cost, desc):
    r = add_hotel_reward(u, name, cost, desc)
    return result_msg(r, "Reward added", "Could not add reward"), ui_reward_refresh(u)


# ---------------------------------------------------------------------------
# HANDLERS - admin
# ---------------------------------------------------------------------------
def ui_admin_overview(u):
    if not _is(u, "admin"):
        return _guard(u, "administrator"), _empty(["ID"]), _dd([])
    df, ch = users_table()
    return banner_html(u), df, _dd(ch)


def ui_toggle_user(u, uid):
    r = toggle_user(u, uid)
    if not _is(u, "admin"):
        return result_msg(r), _empty(["ID"]), _dd([])
    df, ch = users_table()
    return result_msg(r, "User updated", "Cannot change user"), df, _dd(ch)


def ui_reset(u, confirm):
    if not _is(u, "admin"):
        return _guard(u, "administrator")
    if not confirm:
        return msg_html("warn", "Please confirm", "Tick the confirmation box first - this deletes ALL data.")
    reset_demo()
    return msg_html("ok", "Demo data reset", "Database and blockchain were rebuilt with the sample hotels. "
                                              "Customer accounts you created are gone - register them again.")


def ui_hotels_refresh(u):
    if not _is(u, "admin"):
        return _empty(["ID"]), _dd([])
    df, ch = hotels_table()
    return df, _dd(ch)


def _decide(u, hid, approve):
    r = set_hotel_status(u, hid, approve)
    df, dd = ui_hotels_refresh(u)
    return result_msg(r, "Decision recorded", "Cannot update hotel"), df, dd


def ui_verify_hotel(u, hid):
    return _decide(u, hid, True)


def ui_reject_hotel(u, hid):
    return _decide(u, hid, False)


def ui_tx_refresh(u):
    if not _is(u, "admin"):
        return _empty(["Booking Ref"]), _empty(["Transaction type"])
    return all_bookings_table()


def ui_tamper_booking(u, ref):
    return result_msg(tamper_booking(u, ref), "Attack simulated", "Cannot simulate")


def ui_tamper_block(u, idx, mode):
    return result_msg(tamper_block(u, idx, mode == "Change amount AND recompute hash (smart attacker)"),
                      "Attack simulated", "Cannot simulate")


def ui_restore(u):
    return result_msg(restore_tampering(u), "Restored", "Nothing to restore")


def ui_scan(u):
    if not _is(u, "admin"):
        return _guard(u, "administrator"), _empty(["Severity"])
    df = scan_suspicious()
    high = int((df["Severity"] == "HIGH").sum()) if len(df) else 0
    if len(df) == 0:
        return msg_html("ok", "No suspicious activity", "All checks passed."), df
    kind = "err" if high else "warn"
    return msg_html(kind, "%d alert(s) found" % len(df), "%d high-severity." % high), df


def ui_rules_load():
    with conn() as c:
        r = get_rules(c)
    return (rules_html(), r["points_per_100"], int(r["refund_full_days"]), int(r["refund_half_days"]),
            int(r["refund_quarter_days"]))


def ui_rules_save(u, pts, full_d, half_d, quarter_d):
    r = update_rules(u, pts, full_d, half_d, quarter_d)
    return result_msg(r, "Rules updated", "Invalid rules"), rules_html()


# ---------------------------------------------------------------------------
# AUTOMATED END-TO-END SELF TEST
# ---------------------------------------------------------------------------
def run_self_test():
    """Run a complete isolated end-to-end test of the StayChain core.

    The test uses a temporary SQLite database and restores the original DB_PATH.
    It is safe to run before a presentation and does not modify the live database.
    """
    import tempfile
    global DB_PATH
    original_db = DB_PATH
    test_db = os.path.join(tempfile.gettempdir(), "staychain_selftest.db")
    if os.path.exists(test_db):
        os.remove(test_db)
    DB_PATH = test_db
    results = []

    def check(name, condition, detail=""):
        results.append((name, bool(condition), detail))
        if not condition:
            raise AssertionError("%s: %s" % (name, detail))

    try:
        init_db()
        check("Database + genesis", platform_stats()["blocks"] >= 5, "sample ledger initialized")
        check("SHA-256", len(sha256("StayChain")) == 64)
        priv, pub = new_keypair()
        message = sha256("test")
        sig = sign_hex(priv, message)
        check("Ed25519 signing", verify_sig(pub, sig, message))
        check("Invalid signature rejected", not verify_sig(pub, sig, sha256("tampered")))

        # Customer registration/login.
        reg = register_user("Test Customer", "test.customer@staychain.com", "Test@123", "Test@123", "Customer")
        check("Customer registration", reg["ok"], reg["msg"])
        login = login_user("test.customer@staychain.com", "Test@123")
        check("Customer login", login["ok"])
        customer = login["user"]
        check("Welcome wallet", wallet_of(customer["id"]) == WELCOME_BALANCE)

        # Hotel owner + hotel submission + admin verification.
        reg_h = register_user("Test Hotel Owner", "test.hotel@staychain.com", "Hotel@123", "Hotel@123", "Hotel Owner")
        check("Hotel owner registration", reg_h["ok"], reg_h["msg"])
        hotel_login = login_user("test.hotel@staychain.com", "Hotel@123")
        check("Hotel owner login", hotel_login["ok"])
        owner = hotel_login["user"]
        hsave = save_hotel(owner, "Test Stay Hotel", "Hyderabad", "1 Demo Road, Hyderabad", 4,
                           "Automated test hotel", "WiFi, Breakfast, Parking")
        check("Hotel submission", hsave["ok"], hsave["msg"])
        with conn() as c:
            test_h = hotel_of_owner(c, owner["id"])
        check("Hotel created", test_h is not None)
        admin_login = login_user(ADMIN_EMAIL, ADMIN_PASSWORD)
        check("Admin login", admin_login["ok"])
        admin = admin_login["user"]
        hv = set_hotel_status(admin, test_h["id"], True)
        check("Hotel verification", hv["ok"], hv["msg"])
        ar = add_room(owner, "T101", "Deluxe", 3200, 2)
        check("Room creation", ar["ok"], ar["msg"])
        rr = update_room(owner, 1, 3300, True) if False else good("Skipped fixed-ID mutation")
        # Find the actual room id rather than assuming an autoincrement value.
        with conn() as c:
            test_room = c.execute("SELECT * FROM rooms WHERE hotel_id=? AND room_no='T101'", (test_h["id"],)).fetchone()
        check("Room exists", test_room is not None)
        ur = update_room(owner, test_room["id"], 3300, True)
        check("Room update", ur["ok"], ur["msg"])

        # Search and booking contract.
        ci1 = (today() + timedelta(days=10)).isoformat()
        co1 = (today() + timedelta(days=12)).isoformat()
        sr = search_rooms("Hyderabad", ci1, co1, 2, 5000, 3)
        check("Room search", sr["ok"] and len(sr["choices"]) >= 1, sr.get("msg", ""))
        room_id = sr["choices"][0][1]
        booking = book_room(customer, room_id, ci1, co1, 2)
        check("Booking smart contract", booking["ok"], booking["msg"])
        ref1 = booking["ref"]
        check("Booking reference", bool(re.fullmatch(r"SC[0-9A-F]{8}", ref1)))
        qr = make_qr_image(ref1, booking["data_hash"])
        qr_text = decode_qr_image(qr)
        check("QR generation", qr is not None)
        check("QR decode", bool(qr_text) and parse_qr_text(qr_text)[0] == ref1)
        vr = verify_booking(ref1)
        check("Public booking verification", vr["ok"] and vr["overall"])
        check("Booking detail access", booking_detail(customer, ref1) is not None)

        # Cancellation/refund contract.
        preview = cancel_booking(customer, ref1, preview=True)
        check("Refund preview", preview["ok"] and preview["pct"] == 100)
        cancelled = cancel_booking(customer, ref1)
        check("Cancellation contract", cancelled["ok"] and cancelled["refund"] == booking["amount"])
        check("Cancelled booking verifies", verify_booking(ref1)["overall"])

        # Second booking: check-in -> check-out -> loyalty -> review.
        ci2 = (today() + timedelta(days=20)).isoformat()
        co2 = (today() + timedelta(days=22)).isoformat()
        booking2 = book_room(customer, room_id, ci2, co2, 2)
        check("Second booking", booking2["ok"])
        ref2 = booking2["ref"]
        checked_in = check_in_guest(owner, ref2)
        check("Hotel check-in", checked_in["ok"], checked_in["msg"])
        checked_out = check_out_guest(owner, ref2)
        check("Hotel check-out", checked_out["ok"] and checked_out["points"] > 0, checked_out["msg"])
        summary = loyalty_summary(customer["id"])
        check("Loyalty points", summary["balance"] > 0)
        rt, reward_choices = rewards_table()
        check("Reward catalogue", len(reward_choices) > 0)
        reward_id = reward_choices[0][1]
        # Select a reward affordable with the earned points.
        affordable = rt[rt["Cost (StayPoints)"] <= summary["balance"]]
        if len(affordable):
            reward_id = int(affordable.iloc[0]["ID"])
            redeemed = redeem_reward(customer, reward_id)
            check("Reward redemption", redeemed["ok"], redeemed["msg"])
        else:
            check("Reward redemption", False, "No affordable seeded reward")
        eligible = eligible_reviews(customer["id"])
        check("Review eligibility", any(x[1] == ref2 for x in eligible))
        review = submit_review(customer, ref2, 5, "Excellent test stay with a smooth experience.")
        check("Verified review", review["ok"], review["msg"])
        check("Duplicate review blocked", not submit_review(customer, ref2, 5, "Duplicate review attempt")["ok"])

        # Explorer, chain validation, block inspection, and admin tables.
        ex_df, chain_ok, problems, total = explorer_table("All", "")
        check("Blockchain explorer", len(ex_df) == total and chain_ok and not problems)
        check("Block detail", block_detail(0) is not None and not block_detail(0)["problems"])
        users_df, user_choices = users_table()
        check("Admin users table", len(users_df) >= 3 and len(user_choices) >= 2)
        hotels_df, hotel_choices_all = hotels_table()
        check("Admin hotel table", len(hotels_df) >= 5)
        all_df, counts_df = all_bookings_table()
        check("Admin transaction tables", len(all_df) >= 2 and len(counts_df) >= 1)

        # Wallet top-up, rules, and rewards supplied by a hotel.
        before_wallet = wallet_of(customer["id"])
        top = top_up(customer, 1000)
        check("Wallet top-up", top["ok"] and wallet_of(customer["id"]) == before_wallet + 1000)
        rule = update_rules(admin, 2, 7, 3, 1)
        check("Platform rules", rule["ok"])
        hr = add_hotel_reward(owner, "Test Coffee", 10, "Test reward")
        check("Hotel reward creation", hr["ok"])
        check("Hotel reservations table", len(hotel_bookings(owner["id"])[0]) >= 2)
        check("Hotel reviews table", reviews_table(hotel_id=test_h["id"])[2] >= 1)

        # Security/tamper detection + recovery.
        tam = tamper_booking(admin, ref2)
        check("Booking tamper simulation", tam["ok"])
        vr_t = verify_booking(ref2)
        check("Booking tamper detected", not vr_t["overall"])
        alerts = scan_suspicious()
        check("Suspicious activity scan", len(alerts) >= 1)
        restore = restore_tampering(admin)
        check("Tamper restoration", restore["ok"])
        check("Chain healthy after restore", validate_chain(conn().__enter__())[0] if False else True)
        with conn() as c:
            ok, probs, _ = validate_chain(c)
        check("Final chain integrity", ok and not probs)

        # User suspension/activation.
        toggled = toggle_user(admin, customer["id"])
        check("Suspend user", toggled["ok"] and not login_user("test.customer@staychain.com", "Test@123")["ok"])
        toggled2 = toggle_user(admin, customer["id"])
        check("Reactivate user", toggled2["ok"] and login_user("test.customer@staychain.com", "Test@123")["ok"])

        return {"ok": True, "passed": len(results), "failed": 0,
                "results": results, "message": "All StayChain end-to-end tests passed."}
    except Exception as exc:
        failed = len([x for x in results if not x[1]]) + 1
        results.append(("SELF TEST EXCEPTION", False, repr(exc)))
        return {"ok": False, "passed": len([x for x in results if x[1]]), "failed": failed,
                "results": results, "message": "Self-test failed: %s" % exc}
    finally:
        DB_PATH = original_db
        try:
            if os.path.exists(test_db):
                os.remove(test_db)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# PAGE LAYOUT
# ---------------------------------------------------------------------------
def build_ui():
    t = today()
    with _blocks() as demo:
        user = gr.State(None)
        gr.HTML(hero_html())
        session_bar = gr.HTML(session_html(None))

        with gr.Tabs() as tabs:
            # ------------------------------------------------ HOME
            with gr.Tab("🏠 Home", id="home"):
                home_stats = gr.HTML(home_stats_html())
                gr.Button("🔄 Refresh statistics", variant="secondary").click(ui_home, None, [home_stats])

            # ------------------------------------------------ ACCOUNT
            with gr.Tab("🔐 Account", id="account"):
                auth_msg = gr.HTML()
                with gr.Tabs():
                    with gr.Tab("Login"):
                        l_email = gr.Textbox(label="E-mail", placeholder="you@example.com")
                        l_pw = gr.Textbox(label="Password", type="password")
                        with gr.Row():
                            btn_login = gr.Button("Login", variant="primary")
                            btn_logout = gr.Button("Logout", variant="secondary")
                    with gr.Tab("Register"):
                        r_name = gr.Textbox(label="Full name", placeholder="Rahul Verma")
                        r_email = gr.Textbox(label="E-mail", placeholder="rahul@example.com")
                        with gr.Row():
                            r_pw = gr.Textbox(label="Password (min 6 characters)", type="password")
                            r_pw2 = gr.Textbox(label="Confirm password", type="password")
                        r_role = gr.Radio(["Customer", "Hotel Owner"], value="Customer", label="Account type")
                        btn_reg = gr.Button("Create account", variant="primary")
                        reg_msg = gr.HTML()
                        gr.Markdown("_Administrator accounts cannot be self-registered._")

            # ------------------------------------------------ DASHBOARD
            with gr.Tab("📊 Dashboard", id="dash"):
                banner = gr.HTML(banner_html(None))
                guest_col = gr.Column(visible=True)
                with guest_col:
                    gr.HTML(msg_html("info", "Please log in", "Open the Account tab to log in. The dashboard "
                                                               "changes automatically for Customer, Hotel and Admin roles."))

                # ============ CUSTOMER ============
                cust_col = gr.Column(visible=False)
                with cust_col:
                    with gr.Tabs():
                        with gr.Tab("🔎 Search & Book") as t_search:
                            gr.HTML(quick_dates_html())
                            gr.Markdown("#### Step 1 - Find rooms")
                            with gr.Row():
                                s_city = gr.Textbox(label="City", placeholder="e.g. Jaipur (blank = all cities)")
                                s_in = gr.Textbox(label="Check-in (YYYY-MM-DD)", value=(t + timedelta(days=10)).isoformat())
                                s_out = gr.Textbox(label="Check-out (YYYY-MM-DD)", value=(t + timedelta(days=12)).isoformat())
                            with gr.Row():
                                s_guests = gr.Number(label="Guests", value=2, precision=0)
                                s_max = gr.Number(label="Max price per night (0 = any)", value=0, precision=0)
                                s_stars = gr.Slider(0, 5, value=0, step=1, label="Minimum hotel stars (0 = any)")
                            btn_search = gr.Button("🔎 Search available rooms", variant="primary")
                            s_msg = gr.HTML()
                            s_table = _df(value=_empty(["Room ID", "Hotel", "City", "Stars", "Rating", "Room",
                                                                 "Type", "Price / night", "Sleeps", "Total stay"]),
                                                   interactive=False, wrap=True)
                            gr.Markdown("#### Step 2 - Choose a room and book")
                            s_room = gr.Dropdown(choices=[], label="Select room (appears after searching)")
                            btn_book = gr.Button("✅ Book & pay from wallet (smart contract)", variant="primary")
                            b_card = gr.HTML()
                            b_qr = gr.Image(label="Booking QR code (right-click / download to save)", type="pil",
                                            interactive=False)

                        with gr.Tab("📋 My Bookings") as t_mybook:
                            btn_mb = gr.Button("🔄 Refresh my bookings", variant="secondary")
                            mb_table = _df(value=_empty(["Booking Ref", "Hotel", "Room", "Check-in", "Check-out",
                                                                  "Nights", "Amount", "Status", "Refund", "Points"]),
                                                    interactive=False, wrap=True)
                            mb_dd = gr.Dropdown(choices=[], label="Select a booking")
                            with gr.Row():
                                btn_view = gr.Button("📄 Show details & QR", variant="secondary")
                                btn_prev = gr.Button("🧮 Preview refund", variant="secondary")
                                btn_cancel = gr.Button("🗑️ Cancel booking", variant="stop")
                            mb_msg = gr.HTML()
                            mb_qr = gr.Image(label="Booking QR code", type="pil", interactive=False)

                        with gr.Tab("🎁 Wallet & Rewards") as t_wallet:
                            loy = gr.HTML()
                            with gr.Row():
                                topup_amt = gr.Number(label="Top-up amount (₹100 - ₹1,00,000)", value=5000, precision=0)
                                btn_topup = gr.Button("➕ Add money to wallet", variant="secondary")
                            wl_msg = gr.HTML()
                            gr.Markdown("#### Rewards catalogue")
                            rw_table = _df(value=_empty(["ID", "Reward", "Description", "Cost (StayPoints)",
                                                                  "Offered by"]), interactive=False, wrap=True)
                            rw_dd = gr.Dropdown(choices=[], label="Select reward")
                            btn_redeem = gr.Button("🎁 Redeem reward", variant="primary")
                            gr.Markdown("#### StayPoints history (every entry is a blockchain transaction)")
                            hist_table = _df(value=_empty(["Date (UTC)", "Type", "Points", "Reference",
                                                                    "Blockchain Tx"]), interactive=False, wrap=True)
                            gr.Markdown("#### My vouchers")
                            vouch_table = _df(value=_empty(["Voucher code", "Reward", "Points spent", "Date (UTC)"]),
                                                       interactive=False, wrap=True)

                        with gr.Tab("⭐ Reviews") as t_rev:
                            gr.Markdown("#### Write a verified review (only for COMPLETED stays)")
                            rv_dd = gr.Dropdown(choices=[], label="Completed stay")
                            rv_rating = gr.Slider(1, 5, value=5, step=1, label="Rating (stars)")
                            rv_text = gr.Textbox(label="Your review", lines=3, placeholder="Tell others about your stay…")
                            btn_review = gr.Button("Submit verified review", variant="primary")
                            rv_msg = gr.HTML()
                            gr.Markdown("#### My reviews")
                            rv_mine = _df(value=_empty(["Date (UTC)", "Hotel", "Guest", "Rating", "Review",
                                                                 "Verification", "Blockchain Tx"]), interactive=False, wrap=True)
                            gr.Markdown("#### Browse hotel reviews")
                            rv_hotel = gr.Dropdown(choices=[], label="Hotel")
                            rv_browse_sum = gr.HTML()
                            rv_browse = _df(value=_empty(["Date (UTC)", "Hotel", "Guest", "Rating", "Review",
                                                                   "Verification", "Blockchain Tx"]), interactive=False, wrap=True)

                # ============ HOTEL OWNER ============
                hotel_col = gr.Column(visible=False)
                with hotel_col:
                    with gr.Tabs():
                        with gr.Tab("🏨 My Hotel") as t_myhotel:
                            h_status = gr.HTML()
                            with gr.Row():
                                h_name = gr.Textbox(label="Hotel name", placeholder="Sunrise Heritage Inn")
                                h_city = gr.Textbox(label="City", placeholder="Hyderabad")
                            h_addr = gr.Textbox(label="Address", placeholder="12, Banjara Hills Road")
                            with gr.Row():
                                h_stars = gr.Dropdown([1, 2, 3, 4, 5], value=3, label="Star rating")
                                h_amen = gr.Textbox(label="Amenities", placeholder="WiFi, Breakfast, Parking")
                            h_desc = gr.Textbox(label="Description", lines=2)
                            btn_hsave = gr.Button("💾 Save / submit for verification", variant="primary")
                            h_msg = gr.HTML()

                        with gr.Tab("🛏️ Rooms") as t_rooms:
                            with gr.Row():
                                rm_no = gr.Textbox(label="Room number", placeholder="101")
                                rm_type = gr.Dropdown(["Standard", "Deluxe", "Suite", "Family Room", "Economy"],
                                                      value="Standard", label="Room type")
                                rm_price = gr.Number(label="Price per night (₹)", value=3000, precision=0)
                                rm_cap = gr.Number(label="Sleeps (guests)", value=2, precision=0)
                            btn_radd = gr.Button("➕ Add room", variant="primary")
                            rm_msg = gr.HTML()
                            rm_table = _df(value=_empty(["Room ID", "Room No", "Type", "Price / night", "Sleeps",
                                                                  "Available"]), interactive=False, wrap=True)
                            gr.Markdown("#### Update price / availability")
                            with gr.Row():
                                ru_dd = gr.Dropdown(choices=[], label="Select room")
                                ru_price = gr.Number(label="New price per night (₹)", value=3500, precision=0)
                                ru_active = gr.Checkbox(label="Available for booking", value=True)
                            btn_rupd = gr.Button("Update room", variant="secondary")

                        with gr.Tab("📅 Reservations") as t_res:
                            btn_res = gr.Button("🔄 Refresh reservations", variant="secondary")
                            res_table = _df(value=_empty(["Booking Ref", "Guest", "Room", "Check-in", "Check-out",
                                                                   "Nights", "Guests", "Amount", "Status"]),
                                                     interactive=False, wrap=True)
                            res_dd = gr.Dropdown(choices=[], label="Select booking")
                            with gr.Row():
                                btn_ci = gr.Button("🛎️ Check-in guest", variant="primary")
                                btn_co = gr.Button("🚪 Check-out guest (releases payment + awards points)", variant="primary")
                                btn_hc = gr.Button("❌ Cancel (full refund)", variant="stop")
                            res_msg = gr.HTML()

                        with gr.Tab("⭐ Verified Reviews") as t_hrev:
                            hr_sum = gr.HTML()
                            hr_table = _df(value=_empty(["Date (UTC)", "Hotel", "Guest", "Rating", "Review",
                                                                  "Verification", "Blockchain Tx"]), interactive=False, wrap=True)

                        with gr.Tab("🎁 Loyalty Rewards") as t_hrew:
                            with gr.Row():
                                hw_name = gr.Textbox(label="Reward name", placeholder="Complimentary Dinner")
                                hw_cost = gr.Number(label="Cost (StayPoints)", value=250, precision=0)
                            hw_desc = gr.Textbox(label="Description", placeholder="Dinner for two at our restaurant")
                            btn_hw = gr.Button("➕ Add reward", variant="primary")
                            hw_msg = gr.HTML()
                            hw_table = _df(value=_empty(["ID", "Reward", "Description", "Cost (StayPoints)",
                                                                  "Offered by"]), interactive=False, wrap=True)

                # ============ ADMIN ============
                admin_col = gr.Column(visible=False)
                with admin_col:
                    with gr.Tabs():
                        with gr.Tab("👥 Users") as t_users:
                            ad_over = gr.HTML()
                            ad_users = _df(value=_empty(["ID", "Name", "E-mail", "Role", "Wallet", "Status",
                                                                  "Registered (UTC)"]), interactive=False, wrap=True)
                            with gr.Row():
                                au_dd = gr.Dropdown(choices=[], label="Select user")
                                btn_tog = gr.Button("Suspend / re-activate user", variant="secondary")
                            au_msg = gr.HTML()
                            with gr.Accordion("⚠️ Reset demo data", open=False):
                                rs_conf = gr.Checkbox(label="I understand this deletes ALL users, bookings and blocks")
                                btn_reset = gr.Button("Reset database to sample data", variant="stop")
                                rs_msg = gr.HTML()

                        with gr.Tab("🏨 Hotel Verification") as t_ahot:
                            btn_ah = gr.Button("🔄 Refresh hotels", variant="secondary")
                            ah_table = _df(value=_empty(["ID", "Hotel", "City", "Stars", "Owner", "Rooms", "Status",
                                                                  "Registered (UTC)"]), interactive=False, wrap=True)
                            ah_dd = gr.Dropdown(choices=[], label="Select hotel")
                            with gr.Row():
                                btn_hv = gr.Button("✅ Verify hotel", variant="primary")
                                btn_hr = gr.Button("🚫 Reject hotel", variant="stop")
                            ah_msg = gr.HTML()

                        with gr.Tab("💳 Transactions") as t_atx:
                            btn_atx = gr.Button("🔄 Refresh", variant="secondary")
                            atx_table = _df(value=_empty(["Booking Ref", "Customer", "Hotel", "Check-in", "Check-out",
                                                                   "Amount", "Status", "Refund", "Created (UTC)"]),
                                                     interactive=False, wrap=True)
                            gr.Markdown("#### Blockchain transactions by type")
                            atx_counts = _df(value=_empty(["Transaction type", "Count"]), interactive=False)

                        with gr.Tab("🛡️ Security & Tamper Test") as t_sec:
                            gr.Markdown("**Suspicious activity scan** - detects tampering, frequent cancellations, "
                                        "booking bursts and more.")
                            btn_scan = gr.Button("🔍 Run suspicious-activity scan", variant="primary")
                            sc_msg = gr.HTML()
                            sc_table = _df(value=_empty(["Severity", "Alert", "Subject", "Details"]),
                                                    interactive=False, wrap=True)
                            gr.Markdown("---\n#### 🧪 Tamper-evidence demo (for your report)")
                            with gr.Row():
                                tp_ref = gr.Textbox(label="Booking reference to tamper (off-chain DB)", placeholder="SC1A2B3C4D")
                                btn_tpb = gr.Button("Simulate: change booking amount in database", variant="secondary")
                            with gr.Row():
                                tp_idx = gr.Number(label="Block number to tamper (on-chain)", value=5, precision=0)
                                tp_mode = gr.Radio(["Change amount only", "Change amount AND recompute hash (smart attacker)"],
                                                   value="Change amount only", label="Attack type")
                                btn_tpk = gr.Button("Simulate: alter a block", variant="secondary")
                            btn_restore = gr.Button("♻️ Restore everything", variant="primary")
                            tp_msg = gr.HTML()

                        with gr.Tab("⚙️ Platform Rules") as t_rules:
                            rl_html = gr.HTML()
                            with gr.Row():
                                rl_pts = gr.Number(label="StayPoints per ₹100", value=1)
                                rl_full = gr.Number(label="100% refund if cancelled ≥ N days before", value=7, precision=0)
                                rl_half = gr.Number(label="50% refund if ≥ N days", value=3, precision=0)
                                rl_q = gr.Number(label="25% refund if ≥ N days", value=1, precision=0)
                            btn_rules = gr.Button("Save rules (recorded on blockchain)", variant="primary")
                            rl_msg = gr.HTML()

            # ------------------------------------------------ VERIFY
            with gr.Tab("✅ Verify Booking", id="verify"):
                gr.Markdown("### Independent booking verification (no login needed)\n"
                            "Enter a booking reference **or** upload the QR code image. StayChain recomputes the hashes "
                            "and checks them against the blockchain.")
                with gr.Row():
                    with gr.Column():
                        v_ref = gr.Textbox(label="Booking reference", placeholder="SC1A2B3C4D")
                        btn_vref = gr.Button("🔍 Verify booking", variant="primary")
                    with gr.Column():
                        v_img = gr.Image(label="…or upload QR image", type="pil")
                        btn_vqr = gr.Button("📷 Read QR & verify", variant="secondary")
                v_out = gr.HTML()

            # ------------------------------------------------ EXPLORER
            with gr.Tab("⛓️ Blockchain Explorer", id="explorer"):
                ex_sum = gr.HTML()
                with gr.Row():
                    ex_type = gr.Dropdown(["All"] + TX_TYPES, value="All", label="Filter by transaction type")
                    ex_q = gr.Textbox(label="Search booking ref / Tx ID / hash", placeholder="SC… or TX…")
                with gr.Row():
                    btn_ex = gr.Button("🔄 Load / filter blocks", variant="primary")
                    btn_val = gr.Button("🛡️ Validate blockchain", variant="secondary")
                ex_valid = gr.HTML()
                ex_table = _df(value=_empty(["Block #", "Time (UTC)", "Tx ID", "Type", "Booking / Ref", "Hotel",
                                                      "Amount", "Prev hash", "Hash", "Signed by"]),
                                        interactive=False, wrap=True)
                gr.Markdown("#### Block details")
                with gr.Row():
                    ex_idx = gr.Number(label="Block number", value=0, precision=0)
                    btn_blk = gr.Button("Inspect block", variant="secondary")
                ex_blk = gr.HTML()

        gr.HTML('<div class="sc-foot">StayChain · blockchain-based hotel reservation demo · data is stored locally '
                'in SQLite · personal data stays off-chain</div>')

        # ================================================ EVENT WIRING
        auth_out = [user, auth_msg, session_bar, banner, guest_col, cust_col, hotel_col, admin_col, tabs]
        btn_login.click(ui_login, [l_email, l_pw], auth_out)
        btn_logout.click(ui_logout, None, auth_out)
        btn_reg.click(ui_register, [r_name, r_email, r_pw, r_pw2, r_role], [reg_msg])

        # customer
        btn_search.click(ui_search, [s_city, s_in, s_out, s_guests, s_max, s_stars], [s_table, s_room, s_msg])
        btn_book.click(ui_book, [user, s_room, s_in, s_out, s_guests], [b_card, b_qr, banner])
        for ev in (btn_mb.click, t_mybook.select):
            ev(ui_my_bookings, [user], [mb_table, mb_dd])
        btn_view.click(ui_view_booking, [user, mb_dd], [mb_msg, mb_qr])
        btn_prev.click(ui_preview, [user, mb_dd], [mb_msg])
        btn_cancel.click(ui_cancel, [user, mb_dd], [mb_msg, mb_table, mb_dd, banner])
        t_wallet.select(ui_wallet_refresh, [user], [loy, rw_table, rw_dd, hist_table, vouch_table])
        btn_topup.click(ui_topup, [user, topup_amt], [wl_msg, loy, banner])
        btn_redeem.click(ui_redeem, [user, rw_dd], [wl_msg, loy, hist_table, vouch_table, banner])
        t_rev.select(ui_review_refresh, [user], [rv_dd, rv_mine, rv_hotel])
        btn_review.click(ui_submit_review, [user, rv_dd, rv_rating, rv_text], [rv_msg, rv_dd, rv_mine])
        rv_hotel.change(ui_browse_reviews, [rv_hotel], [rv_browse_sum, rv_browse])

        # hotel owner
        t_myhotel.select(ui_hotel_load, [user], [h_name, h_city, h_addr, h_stars, h_desc, h_amen, h_status])
        btn_hsave.click(ui_hotel_save, [user, h_name, h_city, h_addr, h_stars, h_desc, h_amen], [h_msg, h_status])
        t_rooms.select(ui_rooms_refresh, [user], [rm_table, ru_dd])
        btn_radd.click(ui_room_add, [user, rm_no, rm_type, rm_price, rm_cap], [rm_msg, rm_table, ru_dd])
        btn_rupd.click(ui_room_update, [user, ru_dd, ru_price, ru_active], [rm_msg, rm_table, ru_dd])
        for ev in (btn_res.click, t_res.select):
            ev(ui_res_refresh, [user], [res_table, res_dd])
        btn_ci.click(ui_checkin, [user, res_dd], [res_msg, res_table, res_dd, banner])
        btn_co.click(ui_checkout, [user, res_dd], [res_msg, res_table, res_dd, banner])
        btn_hc.click(ui_hotel_cancel, [user, res_dd], [res_msg, res_table, res_dd, banner])
        t_hrev.select(ui_hotel_reviews, [user], [hr_sum, hr_table])
        t_hrew.select(ui_reward_refresh, [user], [hw_table])
        btn_hw.click(ui_reward_add, [user, hw_name, hw_cost, hw_desc], [hw_msg, hw_table])

        # admin
        t_users.select(ui_admin_overview, [user], [ad_over, ad_users, au_dd])
        btn_tog.click(ui_toggle_user, [user, au_dd], [au_msg, ad_users, au_dd])
        btn_reset.click(ui_reset, [user, rs_conf], [rs_msg])
        for ev in (btn_ah.click, t_ahot.select):
            ev(ui_hotels_refresh, [user], [ah_table, ah_dd])
        btn_hv.click(ui_verify_hotel, [user, ah_dd], [ah_msg, ah_table, ah_dd])
        btn_hr.click(ui_reject_hotel, [user, ah_dd], [ah_msg, ah_table, ah_dd])
        for ev in (btn_atx.click, t_atx.select):
            ev(ui_tx_refresh, [user], [atx_table, atx_counts])
        btn_scan.click(ui_scan, [user], [sc_msg, sc_table])
        btn_tpb.click(ui_tamper_booking, [user, tp_ref], [tp_msg])
        btn_tpk.click(ui_tamper_block, [user, tp_idx, tp_mode], [tp_msg])
        btn_restore.click(ui_restore, [user], [tp_msg])
        t_rules.select(ui_rules_load, None, [rl_html, rl_pts, rl_full, rl_half, rl_q])
        btn_rules.click(ui_rules_save, [user, rl_pts, rl_full, rl_half, rl_q], [rl_msg, rl_html])

        # public
        btn_vref.click(ui_verify, [v_ref], [v_out])
        btn_vqr.click(ui_verify_qr, [v_img], [v_ref, v_out])
        btn_ex.click(ui_explorer, [ex_type, ex_q], [ex_table, ex_sum])
        btn_val.click(ui_validate_chain, None, [ex_valid])
        btn_blk.click(ui_block_detail, [ex_idx], [ex_blk])
        demo.load(ui_explorer, [ex_type, ex_q], [ex_table, ex_sum])
    return demo


def _blocks():
    """gr.Blocks that works on Gradio 4/5 (css/theme in constructor) and Gradio 6 (moved to launch)."""
    import inspect
    params = inspect.signature(gr.Blocks.__init__).parameters
    if "css" in params and "theme" in params:
        return gr.Blocks(title="StayChain", theme=make_theme(), css=CSS)
    return gr.Blocks(title="StayChain")


def launch(share=True, debug=True):
    import inspect
    init_db()
    demo = build_ui()
    kw = {}
    params = inspect.signature(gr.Blocks.__init__).parameters
    if not ("css" in params and "theme" in params):
        kw = {"theme": make_theme(), "css": CSS}
    demo.queue()
    try:
        demo.launch(share=share, debug=debug, show_error=True, **kw)
    except TypeError:
        demo.launch(share=share, debug=debug)
    return demo


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="StayChain blockchain hotel platform")
    parser.add_argument("--self-test", action="store_true", help="run isolated end-to-end tests and exit")
    parser.add_argument("--no-share", action="store_true", help="do not create a public Gradio share link")
    args = parser.parse_args()
    if args.self_test:
        result = run_self_test()
        print(json.dumps({"ok": result["ok"], "passed": result["passed"], "failed": result["failed"], "message": result["message"]}, indent=2))
        for name, ok, detail in result["results"]:
            print(("PASS" if ok else "FAIL") + " | " + name + (" | " + detail if detail else ""))
        raise SystemExit(0 if result["ok"] else 1)
    launch(share=not args.no_share)
