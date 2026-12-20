"""Lokalni Flask interfejs za postojeći SecureTestData pipeline."""

import csv
import json
import secrets
import shutil
import sqlite3
import time
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_file, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.exceptions import SecurityError
from database import read_database
from dataset import read_csv, write_csv, GRADE_FIELDS
from policy_engine import read_policy, audit_rules
from crypto_methods import ALGORITHMS
from vault import load_cipher, read_mapping
from key_protection import KeyGate, protect_key, finish_plaintext_removal, ACTIVE_KEY, ALLOW_PROMPT
from transform_data import transform, mask_students, replace_grade_ids
from validate_output import validate_output
from web_store import (query, authenticated_user, token_hash, failed_login, login_blocked)

BASE_DIR = Path(__file__).resolve().parent
POLICIES = {"compatible": "Same columns, numeric ID width and full dates", "legacy": "Existing rules", "basic": "Synthetic names", "strict": "Less personal detail", "stable": "Stable HMAC pseudonyms",
            "numeric": "Numeric format-preserving tokens", "minimal": "Redacted names, no birth data"}
LABELS = {"student_id": "Student ID", "first_name": "First name", "last_name": "Last name",
          "email": "Email", "date_of_birth": "Date of birth", "birth_year": "Birth year",
          "birth_year_band": "Birth year band", "grade_id": "Grade ID", "subject": "Subject", "grade": "Grade"}


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def create_app(root=BASE_DIR, test_config=None):
    root = Path(root).resolve()
    app = Flask(__name__, template_folder=str(BASE_DIR / "templates"), static_folder=str(BASE_DIR / "static"))
    session_file = root / ".secrets" / "flask_session.key"
    store = root / "instance" / "web.db"
    if not session_file.is_file() or not store.is_file():
        raise ValueError("Run setup_demo.py first to create the database and local users.")
    session_key = session_file.read_bytes()
    if len(session_key) != 32:
        raise ValueError("Invalid session key file. Restore a valid local session key.")
    app.config.update(SECRET_KEY=session_key, SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=False,
                      SESSION_COOKIE_NAME="securetestdata", PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
                      SESSION_REFRESH_EACH_REQUEST=False, MAX_CONTENT_LENGTH=16384,
                      TRUSTED_HOSTS=["localhost", "127.0.0.1"], ROOT=root, STORE=store)
    if test_config:
        app.config.update(test_config)
    key_gate = KeyGate(root / ".secrets" / "token_map.key")
    app.extensions["key_gate"] = key_gate
    # Novo: odvojeno upravljanje kopijama; postojeće tabele i tajne se ne prepisuju.
    from backups import BackupStore
    backups = BackupStore(root)
    app.extensions["backups"] = backups
    # Hash za nepostojećeg korisnika izbegava trenutni odgovor bez provere lozinke.
    dummy_hash = generate_password_hash(secrets.token_urlsafe(24))

    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    def login_required(view):
        @wraps(view)
        def guarded(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return guarded

    def admin_required(view):
        @wraps(view)
        @login_required
        def guarded(*args, **kwargs):
            if g.user["role"] != "admin":
                abort(403)
            return view(*args, **kwargs)
        return guarded

    @app.before_request
    def security_checks():
        g.user = authenticated_user(store, session.get("auth_token"))
        g.prompt_context = ALLOW_PROMPT.set(False)
        # Ključ ostaje na serveru. Cookie sadrži samo identifikator sesije i CSRF.
        g.key_context = ACTIVE_KEY.set(key_gate.active_key() if g.user else None)
        if request.method == "POST":
            expected = session.get("csrf")
            supplied = request.form.get("csrf_token", "")
            if not isinstance(expected, str) or not secrets.compare_digest(expected.encode(), supplied.encode()):
                abort(400, description="The form expired. Reload the page and try again.")

    @app.teardown_request
    def clear_key_context(error=None):
        if hasattr(g, "key_context"):
            ACTIVE_KEY.reset(g.key_context)
            del g.key_context
        if hasattr(g, "prompt_context"):
            ALLOW_PROMPT.reset(g.prompt_context)
            del g.prompt_context

    @app.after_request
    def response_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'; img-src 'self' data:; script-src 'none'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
        return response

    @app.context_processor
    def common_template_data():
        return {"current_user": g.user, "csrf_token": csrf_token, "labels": LABELS, "policy_names": POLICIES, "map_algorithms": ALGORITHMS,
                "key_protected": key_gate.protected(), "key_available": key_gate.available(),
                "key_plaintext_remaining": key_gate.protected() and key_gate.path.exists(),
                "active_school_run": backups.active("school"),
                "active_lab_runs": {"school": backups.active("lab_school"), "customers": backups.active("lab_customers")}}

    def get_run(run_id):
        if len(run_id) != 32 or any(c not in "0123456789abcdef" for c in run_id):
            abort(404)
        record = query(store, "SELECT * FROM runs WHERE id = ?", (run_id,), one=True)
        if record is None:
            abort(404)
        return record

    def paths(run_id):
        return root / "data" / "runs" / run_id, root / "private" / "web" / run_id

    def all_runs():
        return query(store, "SELECT * FROM runs ORDER BY created_at DESC, rowid DESC")

    def register_run(run_id, policy, count_students, count_grades, duration, kind="transform", parent=None):
        query(store, "INSERT INTO runs VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
              (run_id, policy, now(), count_students, count_grades, duration, kind, parent))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip().lower()[:80]
            password = request.form.get("password", "")
            identity = token_hash((request.remote_addr or "local") + ":" + username)
            if login_blocked(store, identity):
                return render_template("login.html", error="Too many attempts. Try again in five minutes."), 429
            user = query(store, "SELECT * FROM users WHERE username = ?", (username,), one=True)
            valid = check_password_hash(user["password_hash"] if user else dummy_hash, password)
            if user is None or not valid:
                failed_login(store, identity)
                return render_template("login.html", error="Incorrect username or password."), 401
            old_token = session.get("auth_token")
            if old_token:
                query(store, "DELETE FROM auth_sessions WHERE token_hash = ?", (token_hash(old_token),))
            session.clear()
            token = secrets.token_urlsafe(32)
            session["auth_token"] = token
            session.permanent = True
            csrf_token()
            query(store, "DELETE FROM auth_sessions WHERE expires_at <= ?", (int(time.time()),))
            query(store, "INSERT INTO auth_sessions VALUES (?, ?, ?)",
                  (token_hash(token), user["id"], int(time.time()) + 1800))
            query(store, "DELETE FROM login_attempts WHERE identity = ?", (identity,))
            return redirect(url_for("index"))
        if g.user:
            return redirect(url_for("index"))
        return render_template("login.html")

    @app.post("/logout")
    @login_required
    def logout():
        if g.user["role"] == "admin":
            key_gate.lock()
        query(store, "DELETE FROM auth_sessions WHERE token_hash = ?", (token_hash(session["auth_token"]),))
        session.clear()
        return redirect(url_for("login"))

    @app.get("/")
    @login_required
    def index():
        students, grades = read_database(root / "data" / "source.db", "source")
        return render_template("index.html", students=len(students), grades=len(grades), runs=all_runs())

    @app.route("/key-security", methods=["GET", "POST"])
    @admin_required
    def key_security():
        if request.method == "POST":
            action = request.form.get("action")
            if action not in ["protect", "unlock", "lock", "finish_removal"]:
                abort(400)
            identity = token_hash("vault:" + str(g.user["id"]))
            if action != "lock" and login_blocked(store, identity):
                return render_template("key_security.html", error="Too many attempts. Wait five minutes."), 429
            try:
                if action == "protect":
                    password = request.form.get("vault_password", "")
                    confirm = request.form.get("vault_confirm", "")
                    if password != confirm:
                        raise ValueError("Vault passphrases must match.")
                    protect_key(key_gate.path, password)
                    # Posle zaštite ostaje zaključan dok administrator izričito ne otključa.
                    key_gate.lock()
                    flash("Master key encrypted and plaintext file removed. Unlock the vault to use it.", "success")
                elif action == "finish_removal":
                    finish_plaintext_removal(key_gate.path, request.form.get("vault_password", ""))
                    key_gate.lock()
                    flash("Remaining plaintext key removed. The encrypted key is preserved.", "success")
                elif action == "unlock":
                    if not key_gate.protected():
                        raise ValueError("Enable key protection first.")
                    key_gate.unlock(request.form.get("vault_password", ""))
                    flash("Key vault unlocked on this server for five minutes.", "success")
                else:
                    key_gate.lock()
                    flash("Key vault locked.", "success")
                query(store, "DELETE FROM login_attempts WHERE identity = ?", (identity,))
                query(store, "INSERT INTO key_events (user_id, created_at, action) VALUES (?, ?, ?)",
                      (g.user["id"], now(), action))
            except (OSError, ValueError):
                key_gate.lock()
                failed_login(store, identity)
                query(store, "INSERT INTO key_events (user_id, created_at, action) VALUES (?, ?, ?)",
                      (g.user["id"], now(), action + "_rejected"))
                # Lozinka, ključ i sistemske putanje ne ulaze u odgovor ili log.
                return render_template("key_security.html", error="Operation rejected. Check passphrase/confirmation (14–256 characters for protection), current vault state and local file permissions."), 400
            return redirect(url_for("key_security"))
        return render_template("key_security.html")

    @app.get("/source")
    @admin_required
    def source():
        return redirect(url_for("data_view", dataset="live"))

    @app.get("/data")
    @login_required
    def data_view():
        selected = request.args.get("dataset", "live")
        chosen = None
        if selected == "live":
            students, grades = read_database(root / "data" / "source.db", "source")
            if g.user["role"] == "tester":
                policy = read_policy(root / "policies" / "strict.json")
                students, mapping = mask_students(students, policy)
                grades = replace_grade_ids(grades, mapping)
                description = "Dynamic masking: the backend applies the strict policy at request time. The source database stays unchanged. Tokens refresh with each request."
            else:
                description = "Administrator view of the synthetic original in source.db. A tester receives a dynamically masked view of the same source."
        else:
            chosen = get_run(selected)
            output, vault = paths(selected)
            if chosen["kind"] == "demo":
                students = read_csv(output / "students.csv")
                grades = read_csv(output / "grades.csv", GRADE_FIELDS)
                description = "Intentional CSV alteration demo. This separate copy may contain invalid relationships or grades."
            else:
                students, grades = read_database(output / "test.db", "masked")
                description = "Static masked dataset stored in test.db. The CSV downloads are a separate snapshot."
        total = len(students)
        search = request.args.get("q", "").strip().lower()[:100]
        if search:
            filtered = []
            for student in students:
                if search in " ".join(str(v) for v in student.values()).lower():
                    filtered.append(student)
            students = filtered
        try:
            page = max(1, int(request.args.get("page", "1")))
        except ValueError:
            abort(400)
        matched = len(students)
        page_count = max(1, (matched + 19) // 20)
        page = min(page, page_count)
        students = students[(page - 1) * 20:page * 20]
        visible_ids = set()
        for student in students:
            visible_ids.add(student["student_id"])
        visible_grades = []
        for grade in grades:
            if grade["student_id"] in visible_ids:
                visible_grades.append(grade)
        fields = list(students[0]) if students else []
        return render_template("data.html", students=students, grades=visible_grades, fields=fields,
                               runs=all_runs(), selected=selected, chosen=chosen, description=description,
                               total=total, matched=matched, page=page, page_count=page_count, search=search)

    @app.route("/transform", methods=["GET", "POST"])
    @admin_required
    def transform_view():
        name = request.form.get("policy") if request.method == "POST" else request.args.get("policy", "compatible")
        if name not in POLICIES:
            abort(400)
        policy_path = root / "policies" / (name + ".json")
        policy = read_policy(policy_path)
        if request.method == "POST":
            if not key_gate.available():
                flash("Key vault is locked. Unlock it in Key security first.", "error")
                return redirect(url_for("key_security"))
            algorithm = request.form.get("map_algorithm", "fernet")
            if algorithm not in ALGORITHMS:
                abort(400)
            run_id = uuid.uuid4().hex
            output, vault = paths(run_id)
            started = time.perf_counter()
            prepared = False
            try:
                # Novo: neuspešan backup/validacija ne menjaju aktivnu verziju.
                with backups.lock:
                    backup_id = backups.create("school", g.user["id"])
                    report = transform(root / "data" / "original", output, vault, policy_path, True,
                                       root / "data" / "source.db", root / ".secrets" / "token_map.key", algorithm)
                    prepared = True
                    for format_name in ["csv", "sqlite"]:
                        result = validate_output(input_dir=output if format_name == "csv" else None,
                            database_path=output / "test.db" if format_name == "sqlite" else None,
                            source_database=root / "data/source.db", map_path=vault / "token_map.enc",
                            policy_path=policy_path, key_file=root / ".secrets/token_map.key")
                        if not result["valid"]:
                            raise ValueError("Post-transform validation failed")
                    report["backup_before_transformation"] = backup_id
                    (output / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
                    # Windows fix: transakcioni kontekst ne zatvara SQLite vezu.
                    with closing(sqlite3.connect(store)) as connection, connection:
                        connection.execute("INSERT INTO runs VALUES (?,?,?,?,?,?,?,?)",
                            (run_id, name, now(), report["students_processed"], report["grades_processed"],
                             time.perf_counter() - started, "transform", None))
                        connection.execute("INSERT OR REPLACE INTO dataset_state VALUES (?,?)", ("school", run_id))
            except (OSError, ValueError, sqlite3.Error) as error:
                if prepared:
                    shutil.rmtree(output, ignore_errors=True)
                    shutil.rmtree(vault, ignore_errors=True)
                app.logger.warning("Transformation failed: %s", type(error).__name__)
                flash("Transformation failed. Check the local database, policy and key; no existing run was overwritten.", "error")
                return redirect(url_for("transform_view", policy=name))
            flash("Transformation completed and validated. Encrypted backup saved; this run is now active.", "success")
            return redirect(url_for("run_detail", run_id=run_id))
        return render_template("transform.html", policy=policy, selected=name, operations=audit_rules(policy, 0, 0))

    @app.get("/runs/<run_id>")
    @login_required
    def run_detail(run_id):
        record = get_run(run_id)
        output, vault = paths(run_id)
        report = json.loads((output / "report.json").read_text(encoding="utf-8"))
        results = query(store, "SELECT * FROM validations WHERE run_id = ? ORDER BY id DESC", (run_id,))
        for result in results:
            result["result"] = json.loads(result["result_json"])
        return render_template("run.html", run=record, report=report, results=results,
                               has_database=(output / "test.db").is_file())

    @app.post("/runs/<run_id>/validate")
    @login_required
    def validate_view(run_id):
        record = get_run(run_id)
        if not key_gate.available():
            flash("Full validation needs the private map. Ask an administrator to unlock Key security first.", "error")
            return redirect(url_for("run_detail", run_id=run_id))
        format_name = request.form.get("format", "csv")
        if format_name not in ["csv", "sqlite"]:
            abort(400)
        if record["kind"] == "demo" and format_name == "sqlite":
            abort(400)
        output, vault = paths(run_id)
        try:
            result = validate_output(input_dir=output if format_name == "csv" else None,
                database_path=output / "test.db" if format_name == "sqlite" else None,
                source_database=root / "data" / "source.db", map_path=vault / "token_map.enc",
                policy_path=root / "policies" / (record["policy"] + ".json"),
                key_file=root / ".secrets" / "token_map.key")
        except (OSError, ValueError, sqlite3.Error):
            result = {"valid": False, "checks": [{"name": "validation_available", "passed": False,
                      "message": "Validation could not read the dataset, matching map or key."}]}
        # Testeru ne prikazujemo lokalne putanje ili vrednosti iz neispravnog ulaza.
        for check in result["checks"]:
            if check["name"] == "dataset_readable" and not check["passed"]:
                check["message"] = "Dataset is missing, malformed or contains invalid database records."
        query(store, "INSERT INTO validations (run_id, format, created_at, result_json) VALUES (?, ?, ?, ?)",
              (run_id, format_name, now(), json.dumps(result)))
        flash("Validation passed." if result["valid"] else "Validation found errors. Review the checks below.",
              "success" if result["valid"] else "error")
        return redirect(url_for("run_detail", run_id=run_id))

    @app.post("/runs/<run_id>/demo")
    @admin_required
    def demo_change(run_id):
        record = get_run(run_id)
        if record["kind"] != "transform":
            abort(400)
        change = request.form.get("change")
        if change not in ["broken_link", "invalid_grade", "changed_grade"]:
            abort(400)
        source_output, source_vault = paths(run_id)
        new_id = uuid.uuid4().hex
        output, vault = paths(new_id)
        output.mkdir(parents=True, exist_ok=False)
        vault_created = False
        try:
            vault.mkdir(parents=True, exist_ok=False, mode=0o700)
            vault_created = True
            students = read_csv(source_output / "students.csv")
            grades = read_csv(source_output / "grades.csv", GRADE_FIELDS)
            if change == "broken_link":
                # Token učenika je promenjen, a njegove ocene zadržavaju prethodni token.
                students[0]["student_id"] = "stu_" + secrets.token_hex(16)
            elif change == "invalid_grade":
                grades[0]["grade"] = "9"
            else:
                grades[0]["grade"] = "3" if grades[0]["grade"] != "3" else "2"
            write_csv(output / "students.csv", students)
            write_csv(output / "grades.csv", grades)
            shutil.copyfile(source_vault / "token_map.enc", vault / "token_map.enc")
            report = {"stage": "Intentional CSV alteration demo", "change": change, "source_run": run_id,
                      "checks": {}, "policy": read_policy(root / "policies" / (record["policy"] + ".json"))}
            (output / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
            register_run(new_id, record["policy"], len(students), len(grades), 0, "demo", run_id)
        except Exception:
            shutil.rmtree(output)
            if vault_created:
                shutil.rmtree(vault)
            raise
        flash("A separate CSV demo copy was created. Validate it to see the failure; the original run is unchanged.", "success")
        return redirect(url_for("run_detail", run_id=new_id))

    @app.route("/runs/<run_id>/recover", methods=["GET", "POST"])
    @admin_required
    def recover_id(run_id):
        record = get_run(run_id)
        output, vault = paths(run_id)
        original_id = None
        error = None
        token = ""
        if request.method == "POST":
            if not key_gate.available():
                flash("Key vault is locked. Unlock it before recovering an ID.", "error")
                return redirect(url_for("key_security"))
            token = request.form.get("token", "").strip()
            if not token or len(token) > 100:
                abort(400)
            try:
                mapping = read_mapping(vault / "token_map.enc", load_cipher(root / ".secrets" / "token_map.key"))
                for candidate_id, candidate_token in mapping.items():
                    if secrets.compare_digest(candidate_token.encode(), token.encode()):
                        original_id = candidate_id
                        break
                if original_id is None:
                    error = "Token not found in this run."
                # Beležimo samo događaj i rezultat, bez tokena ili originalnog ID-ja.
                query(store, "INSERT INTO recovery_events (run_id, user_id, created_at, success) VALUES (?, ?, ?, ?)",
                      (run_id, g.user["id"], now(), int(original_id is not None)))
            except (OSError, ValueError):
                error = "Recovery rejected. Check the matching key and encrypted map locally."
        return render_template("recover.html", run=record, token=token, original_id=original_id, error=error)

    @app.get("/methods")
    @login_required
    def methods_view():
        return render_template("methods.html")

    @app.get("/runs/<run_id>/download/<filename>")
    @login_required
    def download(run_id, filename):
        get_run(run_id)
        if filename not in ["students.csv", "grades.csv", "report.json", "test.db"]:
            abort(404)
        output, vault = paths(run_id)
        path = (output / filename).resolve()
        if path.parent != output.resolve() or not path.is_file():
            abort(404)
        return send_file(path, as_attachment=True, download_name=filename)

    from web_backups import register_backups
    register_backups(app, backups, key_gate, admin_required)

    from web_lab import register_lab
    register_lab(app, root, store, key_gate, admin_required, login_required, now)

    for status in [400, 403, 404, 429]:
        def error_page(error):
            if isinstance(error, SecurityError):
                # Za odbačen Host ne postoji URL adapter za renderovanje linkova.
                return "Untrusted host. Use http://127.0.0.1:5000", 400
            messages = {400: "The request could not be accepted. Reload the page and try again.",
                        403: "Your role does not allow this operation.", 404: "This page or export does not exist.",
                        429: "Too many requests. Please wait before trying again."}
            return render_template("error.html", code=error.code, message=messages[error.code]), error.code
        app.register_error_handler(status, error_page)
    return app


if __name__ == "__main__":
    try:
        app = create_app()
        # Samo lokalni demo: debugger i automatski reloader nisu uključeni.
        app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)
    except (OSError, ValueError, sqlite3.Error) as error:
        raise SystemExit(f"Cannot start: {error}") from None
