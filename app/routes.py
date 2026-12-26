import os, uuid
from functools import wraps
from flask import Blueprint, render_template, request, redirect, url_for, session, flash, current_app, send_from_directory, abort
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
from .database import connect, log_action

bp = Blueprint("main", __name__)

def current_user():
    if not session.get("user_id"): return None
    with connect() as db:
        return db.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            return redirect(url_for("main.login"))
        return fn(*args, **kwargs)
    return wrapper

def role_required(*roles):
    def decorator(fn):
        @wraps(fn)
        @login_required
        def wrapper(*args, **kwargs):
            user = current_user()
            if user["role"] not in roles:
                abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return decorator

@bp.route("/")
def index():
    return redirect(url_for("main.dashboard")) if current_user() else redirect(url_for("main.login"))

@bp.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username","").strip()
        password = request.form.get("password","")
        with connect() as db:
            user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            log_action(user["id"], "login", "ورود موفق")
            return redirect(url_for("main.dashboard"))
        flash("نام کاربری یا رمز عبور اشتباه است.")
    return render_template("login.html")

@bp.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username","").strip()
        password = request.form.get("password","")
        organization = request.form.get("organization","Main").strip() or "Main"
        if len(username) < 3 or len(password) < 8:
            flash("نام کاربری حداقل ۳ و رمز عبور حداقل ۸ کاراکتر باشد.")
        else:
            try:
                with connect() as db:
                    db.execute("INSERT INTO users(username,password_hash,organization,role) VALUES(?,?,?,'viewer')",
                               (username, generate_password_hash(password), organization))
                flash("حساب ساخته شد؛ اکنون وارد شوید.")
                return redirect(url_for("main.login"))
            except Exception:
                flash("این نام کاربری قبلاً ثبت شده یا اطلاعات نامعتبر است.")
    return render_template("register.html")

@bp.route("/logout")
@login_required
def logout():
    user = current_user()
    log_action(user["id"], "logout", "خروج از حساب")
    session.clear()
    return redirect(url_for("main.login"))

@bp.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    with connect() as db:
        own = db.execute("SELECT * FROM files WHERE owner_id=? ORDER BY id DESC", (user["id"],)).fetchall()
        shared = db.execute("""SELECT f.* FROM files f JOIN permissions p ON p.file_id=f.id
                               WHERE p.user_id=? ORDER BY f.id DESC""", (user["id"],)).fetchall()
    return render_template("dashboard.html", user=user, own=own, shared=shared)

@bp.route("/upload", methods=["POST"])
@role_required("admin","editor")
def upload():
    user = current_user()
    file = request.files.get("file")
    if not file or not file.filename:
        flash("فایلی انتخاب نشده است."); return redirect(url_for("main.dashboard"))
    original = secure_filename(file.filename)
    stored = uuid.uuid4().hex + "_" + original
    file.save(os.path.join(current_app.config["UPLOAD_FOLDER"], stored))
    with connect() as db:
        db.execute("INSERT INTO files(original_name,stored_name,owner_id,organization) VALUES(?,?,?,?)",
                   (original, stored, user["id"], user["organization"]))
    log_action(user["id"], "upload", original)
    flash("فایل با موفقیت بارگذاری شد.")
    return redirect(url_for("main.dashboard"))

@bp.route("/download/<int:file_id>")
@login_required
def download(file_id):
    user = current_user()
    with connect() as db:
        f = db.execute("SELECT * FROM files WHERE id=?", (file_id,)).fetchone()
        permitted = f and (f["owner_id"] == user["id"] or user["role"] == "admin" and f["organization"] == user["organization"] or
                           db.execute("SELECT 1 FROM permissions WHERE file_id=? AND user_id=?", (file_id,user["id"])).fetchone())
    if not permitted: abort(403)
    log_action(user["id"], "download", f["original_name"])
    return send_from_directory(current_app.config["UPLOAD_FOLDER"], f["stored_name"], as_attachment=True, download_name=f["original_name"])

@bp.route("/share/<int:file_id>", methods=["GET","POST"])
@role_required("admin","editor")
def share(file_id):
    user = current_user()
    with connect() as db:
        f = db.execute("SELECT * FROM files WHERE id=?", (file_id,)).fetchone()
        if not f or (f["owner_id"] != user["id"] and user["role"] != "admin"): abort(403)
        people = db.execute("SELECT id,username FROM users WHERE organization=? AND id!=? ORDER BY username",
                            (user["organization"],user["id"])).fetchall()
        if request.method == "POST":
            target = request.form.get("user_id")
            target_user = db.execute("SELECT * FROM users WHERE id=? AND organization=?", (target,user["organization"])).fetchone()
            if target_user:
                db.execute("INSERT OR IGNORE INTO permissions(file_id,user_id) VALUES(?,?)", (file_id,target_user["id"]))
                log_action(user["id"], "share", f"{f['original_name']} با {target_user['username']}")
                flash("دسترسی فایل اعطا شد.")
            else: flash("کاربر باید عضو سازمان خودتان باشد.")
            return redirect(url_for("main.dashboard"))
    return render_template("share.html", file=f, people=people)

@bp.route("/admin")
@role_required("admin")
def admin():
    with connect() as db:
        users = db.execute("SELECT id,username,organization,role,created_at FROM users ORDER BY id").fetchall()
        logs = db.execute("SELECT l.*,u.username FROM logs l LEFT JOIN users u ON u.id=l.user_id ORDER BY l.id DESC LIMIT 100").fetchall()
    return render_template("admin.html", users=users, logs=logs)

@bp.route("/admin/role/<int:user_id>", methods=["POST"])
@role_required("admin")
def change_role(user_id):
    role = request.form.get("role")
    if role not in ("admin","editor","viewer"): abort(400)
    with connect() as db:
        db.execute("UPDATE users SET role=? WHERE id=?", (role,user_id))
    log_action(current_user()["id"], "role_change", f"user {user_id} -> {role}")
    flash("نقش کاربر تغییر کرد.")
    return redirect(url_for("main.admin"))
