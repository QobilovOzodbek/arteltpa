import os
import json
import uuid
import sqlite3
from datetime import datetime
from functools import wraps
from flask import (
    Flask, render_template, request, jsonify,
    session, send_from_directory
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = os.environ.get("OTK_SECRET_KEY", "artel-otk-super-secret-2026")

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "otk.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "static", "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

# 50 MB video limiti + kichik zaxira
MAX_VIDEO_SIZE = 50 * 1024 * 1024
MAX_IMAGE_SIZE = 15 * 1024 * 1024
app.config["MAX_CONTENT_LENGTH"] = 55 * 1024 * 1024

ALLOWED_IMAGES = {"png", "jpg", "jpeg", "jfif", "webp", "gif", "heic", "heif", "bmp", "tif", "tiff", "avif"}
ALLOWED_VIDEOS = {"mp4", "webm", "mov", "mkv", "avi"}


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        full_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('admin', 'moderator', 'promotr')),
        created_at TEXT NOT NULL
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS parts (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        sap TEXT NOT NULL,
        material TEXT DEFAULT '',
        note TEXT DEFAULT '',
        image_path TEXT DEFAULT '',
        video_path TEXT DEFAULT '',
        marks_json TEXT DEFAULT '[]',
        strokes_json TEXT DEFAULT '[]',
        created_by INTEGER,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS defects (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        part_id TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT DEFAULT '',
        severity TEXT NOT NULL CHECK(severity IN ('low', 'medium', 'high')) DEFAULT 'medium',
        mark_number INTEGER,
        image_path TEXT DEFAULT '',
        video_path TEXT DEFAULT '',
        created_by INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (part_id) REFERENCES parts(id) ON DELETE CASCADE,
        FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE CASCADE
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS defect_recipients (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        defect_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('new', 'in_progress', 'resolved')) DEFAULT 'new',
        comment TEXT DEFAULT '',
        updated_at TEXT NOT NULL,
        FOREIGN KEY (defect_id) REFERENCES defects(id) ON DELETE CASCADE,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        UNIQUE(defect_id, user_id)
    )
    """)

    # Standart admin: login=admin, parol=admin
    cur.execute("SELECT id FROM users WHERE username = 'admin'")
    if not cur.fetchone():
        cur.execute(
            "INSERT INTO users (username, full_name, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)",
            ("admin", "Administrator", generate_password_hash("admin"), "admin", now_str())
        )

    conn.commit()
    conn.close()


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def allowed_ext(filename, allowed):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in allowed


def save_uploaded_file(file_obj, kind):
    if not file_obj or not file_obj.filename:
        return None, "Fayl tanlanmagan"

    filename = secure_filename(file_obj.filename)
    allowed = ALLOWED_IMAGES if kind == "image" else ALLOWED_VIDEOS
    max_size = MAX_IMAGE_SIZE if kind == "image" else MAX_VIDEO_SIZE

    if not allowed_ext(filename, allowed):
        return None, f"Ruxsat etilmagan fayl turi. Ruxsat: {', '.join(sorted(allowed))}"

    file_obj.seek(0, os.SEEK_END)
    size = file_obj.tell()
    file_obj.seek(0)

    if size > max_size:
        mb = max_size // (1024 * 1024)
        return None, f"Fayl hajmi {mb} MB dan oshmasligi kerak"

    ext = filename.rsplit(".", 1)[1].lower()
    new_name = f"{kind}_{uuid.uuid4().hex}.{ext}"
    save_path = os.path.join(UPLOAD_DIR, new_name)
    file_obj.save(save_path)
    return f"/static/uploads/{new_name}", None


def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    conn = get_db()
    user = conn.execute(
        "SELECT id, username, full_name, role, created_at FROM users WHERE id = ?",
        (uid,)
    ).fetchone()
    conn.close()
    return dict(user) if user else None


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            return jsonify({"error": "Tizimga kiring"}), 401
        return f(user, *args, **kwargs)
    return wrapper


def roles_required(*roles):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            user = current_user()
            if not user:
                return jsonify({"error": "Tizimga kiring"}), 401
            if user["role"] not in roles:
                return jsonify({"error": "Bu amal uchun ruxsatingiz yo'q"}), 403
            return f(user, *args, **kwargs)
        return wrapper
    return decorator


@app.errorhandler(413)
def too_large(e):
    return jsonify({"error": "Fayl hajmi ruxsat etilgan 50 MB limitdan oshib ketdi"}), 413


# -------------------- SAHIFA --------------------
@app.route("/")
def index():
    return render_template("index.html")


# -------------------- AUTH --------------------
@app.route("/api/me", methods=["GET"])
def api_me():
    user = current_user()
    if not user:
        return jsonify({"user": None})
    conn = get_db()
    unread = conn.execute(
        "SELECT COUNT(*) AS c FROM defect_recipients WHERE user_id = ? AND status = 'new'",
        (user["id"],)
    ).fetchone()["c"]
    conn.close()
    user["unread_defects"] = unread
    return jsonify({"user": user})


@app.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()

    if not row or not check_password_hash(row["password_hash"], password):
        return jsonify({"error": "Login yoki parol noto'g'ri"}), 401

    session["user_id"] = row["id"]
    return jsonify({
        "user": {
            "id": row["id"],
            "username": row["username"],
            "full_name": row["full_name"],
            "role": row["role"]
        }
    })


@app.route("/api/logout", methods=["POST"])
def api_logout():
    session.clear()
    return jsonify({"ok": True})


@app.route("/api/change-password", methods=["POST"])
@login_required
def api_change_password(user):
    data = request.get_json(silent=True) or {}
    old_pw = data.get("old_password") or ""
    new_pw = data.get("new_password") or ""

    if len(new_pw) < 4:
        return jsonify({"error": "Yangi parol kamida 4 belgidan iborat bo'lsin"}), 400

    conn = get_db()
    row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user["id"],)).fetchone()
    if not check_password_hash(row["password_hash"], old_pw):
        conn.close()
        return jsonify({"error": "Hozirgi parol noto'g'ri"}), 400

    conn.execute(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (generate_password_hash(new_pw), user["id"])
    )
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


# -------------------- USERS --------------------
@app.route("/api/users", methods=["GET"])
@login_required
def api_users_list(user):
    conn = get_db()
    rows = conn.execute(
        "SELECT id, username, full_name, role, created_at FROM users ORDER BY id ASC"
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/users", methods=["POST"])
@roles_required("admin")
def api_users_create(user):
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    full_name = (data.get("full_name") or "").strip()
    password = data.get("password") or ""
    role = (data.get("role") or "promotr").strip()

    if not username or not full_name or len(password) < 4:
        return jsonify({"error": "Login, ism va kamida 4 belgili parol kiritilishi shart"}), 400
    if role not in ("admin", "moderator", "promotr"):
        return jsonify({"error": "Rol noto'g'ri"}), 400

    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO users (username, full_name, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)",
            (username, full_name, generate_password_hash(password), role, now_str())
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({"error": "Bu login allaqachon mavjud"}), 409
    conn.close()
    return jsonify({"ok": True}), 201


@app.route("/api/users/<int:uid>", methods=["PUT"])
@roles_required("admin")
def api_users_update(user, uid):
    data = request.get_json(silent=True) or {}
    full_name = (data.get("full_name") or "").strip()
    role = (data.get("role") or "").strip()
    password = data.get("password") or ""

    if not full_name or role not in ("admin", "moderator", "promotr"):
        return jsonify({"error": "Ma'lumotlar noto'g'ri"}), 400

    conn = get_db()
    if uid == user["id"] and role != "admin":
        conn.close()
        return jsonify({"error": "O'zingizning admin rolingizni olib tashlay olmaysiz"}), 400

    if password:
        if len(password) < 4:
            conn.close()
            return jsonify({"error": "Parol kamida 4 belgi bo'lsin"}), 400
        conn.execute(
            "UPDATE users SET full_name = ?, role = ?, password_hash = ? WHERE id = ?",
            (full_name, role, generate_password_hash(password), uid)
        )
    else:
        conn.execute(
            "UPDATE users SET full_name = ?, role = ? WHERE id = ?",
            (full_name, role, uid)
        )
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/users/<int:uid>", methods=["DELETE"])
@roles_required("admin")
def api_users_delete(user, uid):
    if uid == user["id"]:
        return jsonify({"error": "O'zingizni o'chira olmaysiz"}), 400
    conn = get_db()
    conn.execute("DELETE FROM users WHERE id = ?", (uid,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


# -------------------- MEDIA UPLOAD --------------------
@app.route("/api/upload/<kind>", methods=["POST"])
@roles_required("admin", "moderator")
def api_upload(user, kind):
    if kind not in ("image", "video"):
        return jsonify({"error": "Noto'g'ri media turi"}), 400
    f = request.files.get("file")
    url, err = save_uploaded_file(f, kind)
    if err:
        return jsonify({"error": err}), 400
    return jsonify({"url": url})


# -------------------- PARTS --------------------
def serialize_part(row):
    d = dict(row)
    d["marks"] = json.loads(d.pop("marks_json") or "[]")
    d["strokes"] = json.loads(d.pop("strokes_json") or "[]")
    return d


@app.route("/api/parts", methods=["GET"])
@login_required
def api_parts_list(user):
    conn = get_db()
    rows = conn.execute("SELECT * FROM parts ORDER BY name COLLATE NOCASE ASC").fetchall()
    conn.close()
    return jsonify([serialize_part(r) for r in rows])


@app.route("/api/parts", methods=["POST"])
@roles_required("admin", "moderator")
def api_parts_save(user):
    data = request.get_json(silent=True) or {}
    pid = data.get("id") or uuid.uuid4().hex
    name = (data.get("name") or "").strip()
    sap = (data.get("sap") or "").strip()
    material = (data.get("material") or "").strip()
    note = data.get("note") or ""
    image_path = data.get("image_path") or ""
    video_path = data.get("video_path") or ""
    marks = data.get("marks") or []
    strokes = data.get("strokes") or []

    if not name or not sap:
        return jsonify({"error": "Detal nomi va SAP kodi kiritilishi shart"}), 400

    conn = get_db()
    exists = conn.execute("SELECT id FROM parts WHERE id = ?", (pid,)).fetchone()
    if exists:
        conn.execute("""
            UPDATE parts
            SET name=?, sap=?, material=?, note=?, image_path=?, video_path=?,
                marks_json=?, strokes_json=?, updated_at=?
            WHERE id=?
        """, (name, sap, material, note, image_path, video_path,
              json.dumps(marks, ensure_ascii=False),
              json.dumps(strokes, ensure_ascii=False), now_str(), pid))
    else:
        conn.execute("""
            INSERT INTO parts (id, name, sap, material, note, image_path, video_path,
                               marks_json, strokes_json, created_by, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (pid, name, sap, material, note, image_path, video_path,
              json.dumps(marks, ensure_ascii=False),
              json.dumps(strokes, ensure_ascii=False), user["id"], now_str()))
    conn.commit()
    row = conn.execute("SELECT * FROM parts WHERE id = ?", (pid,)).fetchone()
    conn.close()
    return jsonify(serialize_part(row))


@app.route("/api/parts/<pid>", methods=["DELETE"])
@roles_required("admin")
def api_parts_delete(user, pid):
    conn = get_db()
    conn.execute("DELETE FROM parts WHERE id = ?", (pid,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


# -------------------- DEFECTS (XATOLIKLAR) --------------------
@app.route("/api/defects", methods=["GET"])
@login_required
def api_defects_list(user):
    scope = request.args.get("scope", "inbox")  # inbox | sent | all
    conn = get_db()

    if scope == "all" and user["role"] in ("admin", "moderator"):
        rows = conn.execute("""
            SELECT d.*, p.name AS part_name, p.sap AS part_sap,
                   u.full_name AS sender_name, u.username AS sender_username
            FROM defects d
            JOIN parts p ON p.id = d.part_id
            JOIN users u ON u.id = d.created_by
            ORDER BY d.id DESC
        """).fetchall()
    elif scope == "sent":
        rows = conn.execute("""
            SELECT d.*, p.name AS part_name, p.sap AS part_sap,
                   u.full_name AS sender_name, u.username AS sender_username
            FROM defects d
            JOIN parts p ON p.id = d.part_id
            JOIN users u ON u.id = d.created_by
            WHERE d.created_by = ?
            ORDER BY d.id DESC
        """, (user["id"],)).fetchall()
    else:
        rows = conn.execute("""
            SELECT d.*, p.name AS part_name, p.sap AS part_sap,
                   u.full_name AS sender_name, u.username AS sender_username,
                   dr.status AS my_status, dr.comment AS my_comment, dr.updated_at AS my_updated
            FROM defects d
            JOIN defect_recipients dr ON dr.defect_id = d.id
            JOIN parts p ON p.id = d.part_id
            JOIN users u ON u.id = d.created_by
            WHERE dr.user_id = ?
            ORDER BY d.id DESC
        """, (user["id"],)).fetchall()

    result = []
    for r in rows:
        item = dict(r)
        recs = conn.execute("""
            SELECT dr.user_id, dr.status, dr.comment, dr.updated_at,
                   u.full_name, u.username, u.role
            FROM defect_recipients dr
            JOIN users u ON u.id = dr.user_id
            WHERE dr.defect_id = ?
        """, (item["id"],)).fetchall()
        item["recipients"] = [dict(x) for x in recs]
        result.append(item)

    conn.close()
    return jsonify(result)


@app.route("/api/defects", methods=["POST"])
@roles_required("admin", "moderator")
def api_defects_create(user):
    data = request.get_json(silent=True) or {}
    part_id = (data.get("part_id") or "").strip()
    title = (data.get("title") or "").strip()
    description = (data.get("description") or "").strip()
    severity = data.get("severity") or "medium"
    mark_number = data.get("mark_number")
    image_path = data.get("image_path") or ""
    video_path = data.get("video_path") or ""
    recipient_ids = data.get("recipient_ids") or []

    if not part_id or not title:
        return jsonify({"error": "Detal va xatolik sarlavhasi kiritilishi shart"}), 400
    if not recipient_ids:
        return jsonify({"error": "Kamida bitta foydalanuvchini tanlang"}), 400
    if severity not in ("low", "medium", "high"):
        severity = "medium"

    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO defects (part_id, title, description, severity, mark_number,
                             image_path, video_path, created_by, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (part_id, title, description, severity, mark_number,
          image_path, video_path, user["id"], now_str()))
    defect_id = cur.lastrowid

    for rid in set(recipient_ids):
        cur.execute("""
            INSERT OR IGNORE INTO defect_recipients (defect_id, user_id, status, comment, updated_at)
            VALUES (?, ?, 'new', '', ?)
        """, (defect_id, int(rid), now_str()))

    conn.commit()
    conn.close()
    return jsonify({"ok": True, "id": defect_id}), 201


@app.route("/api/defects/<int:did>/status", methods=["PUT"])
@login_required
def api_defect_update_status(user, did):
    data = request.get_json(silent=True) or {}
    status = data.get("status")
    comment = (data.get("comment") or "").strip()

    if status not in ("new", "in_progress", "resolved"):
        return jsonify({"error": "Holat noto'g'ri"}), 400

    conn = get_db()
    cur = conn.execute("""
        UPDATE defect_recipients
        SET status = ?, comment = ?, updated_at = ?
        WHERE defect_id = ? AND user_id = ?
    """, (status, comment, now_str(), did, user["id"]))
    conn.commit()
    updated = cur.rowcount
    conn.close()

    if not updated:
        return jsonify({"error": "Bu xatolik sizga biriktirilmagan"}), 403
    return jsonify({"ok": True})


@app.route("/api/defects/<int:did>", methods=["DELETE"])
@roles_required("admin")
def api_defect_delete(user, did):
    conn = get_db()
    conn.execute("DELETE FROM defects WHERE id = ?", (did,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
