"""
Flask web server for SecureVault.
Run: python app.py
Open: http://localhost:5000
"""
import os, threading, mimetypes
from datetime import datetime
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from database.db import initialize_database, create_connection
from auth.auth import register_user, login_user
from backup.backup_engine import full_backup
from restore.restore_engine import restore_backup
from dashboard.analytics import get_dashboard_data

app = Flask(__name__, static_folder=".", static_url_path="")
CORS(app)

# Allow large uploads (videos, etc.) — 2 GB limit
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024 * 1024

initialize_database()

# Force retrain ML models with new 7-feature realistic schema
# (removes any old 6-feature cached models from previous version)
try:
    from backup.ransomware_detection import force_retrain
    force_retrain()
except Exception as e:
    print(f"[Startup] Model retrain notice: {e}")

# ── Serve frontend ─────────────────────────────────────────────
@app.route("/")
def index():
    return send_from_directory(".", "index.html")

# ── Auth ───────────────────────────────────────────────────────
@app.route("/api/register", methods=["POST"])
def api_register():
    d = request.json
    u, p = d.get("username","").strip(), d.get("password","")
    if not u or not p:
        return jsonify({"success":False,"message":"Username and password required."}), 400
    if len(p) < 6:
        return jsonify({"success":False,"message":"Password must be at least 6 characters."}), 400
    conn = create_connection(); cursor = conn.cursor()
    cursor.execute("SELECT id FROM users WHERE username=?", (u,))
    if cursor.fetchone():
        conn.close()
        return jsonify({"success":False,"message":"Username already exists."}), 409
    conn.close()
    register_user(u, p)
    return jsonify({"success":True,"message":"Account created! Please sign in."})

@app.route("/api/login", methods=["POST"])
def api_login():
    d = request.json
    uid = login_user(d.get("username","").strip(), d.get("password",""))
    if uid:
        return jsonify({"success":True,"user_id":uid,"username":d["username"]})
    return jsonify({"success":False,"message":"Invalid credentials."}), 401

# ── Dashboard ──────────────────────────────────────────────────
@app.route("/api/dashboard")
def api_dashboard():
    uid = request.args.get("user_id", type=int)
    if not uid: return jsonify({"error":"user_id required"}), 400
    resp = jsonify(get_dashboard_data(uid))
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    resp.headers["Pragma"] = "no-cache"
    return resp

# ── Backups List ───────────────────────────────────────────────
@app.route("/api/backups")
def api_backups():
    uid = request.args.get("user_id", type=int)
    if not uid: return jsonify({"error":"user_id required"}), 400
    conn = create_connection(); cursor = conn.cursor()
    cursor.execute("""
        SELECT id, folder_path, backup_type, backup_mode,
               total_files, new_files, risk_score, timestamp
        FROM backups WHERE user_id=? ORDER BY id DESC
    """, (uid,))
    rows = cursor.fetchall(); conn.close()
    return jsonify([{"id":r[0],"folder_path":r[1],"backup_type":r[2],
        "backup_mode":r[3],"total_files":r[4],"new_files":r[5],
        "risk_score":r[6],"timestamp":r[7]} for r in rows])

# ── Backup Job Engine ──────────────────────────────────────────
jobs = {}
job_lock = threading.Lock()
job_counter = 0

@app.route("/api/backup/start", methods=["POST"])
def api_backup_start():
    global job_counter
    d = request.json
    uid   = d.get("user_id")
    folder = d.get("folder_path","").strip()
    secure = d.get("secure_mode", False)
    if not uid or not folder:
        return jsonify({"error":"user_id and folder_path required"}), 400
    if not os.path.isdir(folder):
        return jsonify({"error":f"Folder not found: {folder}"}), 400
    with job_lock:
        job_counter += 1
        jid = job_counter
        jobs[jid] = {"status":"running","log":[],"progress":0}

    def _log(t, m): jobs[jid]["log"].append({"type":t,"msg":m})
    def run():
        try:
            _log("info","🔍 Starting ransomware scan..."); jobs[jid]["progress"]=10
            _log("info","📦 Scanning files and running deduplication..."); jobs[jid]["progress"]=30
            _log("info","🗜 Compressing and ECC+AES encrypting..."); jobs[jid]["progress"]=60
            result = full_backup(folder, uid, secure_mode=secure)
            _log("ok","✅ Backup completed successfully!")
            if secure:
                sp = result.get("secure_path","") if result else ""
                _log("ok", f"🔒 Files hidden in secure_storage/")
                _log("ok", f"📁 Exact path: {sp}")
                jobs[jid]["secure_path"] = sp
            jobs[jid]["progress"]=100; jobs[jid]["status"]="done"
        except Exception as e:
            _log("error",f"❌ Backup failed: {e}"); jobs[jid]["status"]="error"
    threading.Thread(target=run, daemon=True).start()
    return jsonify({"job_id": jid})

# ── Universal File Upload Backup ───────────────────────────────
@app.route("/api/backup/upload", methods=["POST"])
def api_backup_upload():
    """
    Accept uploaded files of ANY type (images, videos, docs, archives, code…).
    Stages them, then runs the full backup pipeline (ransomware scan,
    deduplication, ECC+AES encryption, S3 upload).
    """
    global job_counter

    uid    = request.form.get("user_id", type=int)
    secure = request.form.get("secure_mode", "false").lower() == "true"

    if not uid:
        return jsonify({"error": "user_id required"}), 400

    files = request.files.getlist("files")
    if not files or all(f.filename == "" for f in files):
        return jsonify({"error": "No files received. Please select files before clicking Start Backup."}), 400

    # Timestamped staging folder — isolates concurrent users
    ts      = datetime.now().strftime("%Y%m%d_%H%M%S")
    staging = os.path.join("uploads_staging", str(uid), ts)
    os.makedirs(staging, exist_ok=True)

    saved_files  = []
    skipped      = []
    type_summary = {}

    for f in files:
        if not f.filename:
            continue
        # Honour webkitRelativePath (subfolder structure from folder upload)
        rel_path = f.filename.replace("\\", "/")
        dest     = os.path.join(staging, rel_path)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        try:
            f.save(dest)
            saved_files.append(rel_path)
            mime, _ = mimetypes.guess_type(dest)
            cat = mime.split("/")[0] if mime else (os.path.splitext(rel_path)[1].lower() or "unknown")
            type_summary[cat] = type_summary.get(cat, 0) + 1
        except Exception as e:
            skipped.append(f"{rel_path}: {e}")

    if not saved_files:
        return jsonify({"error": "All files failed to save.", "details": skipped}), 400

    with job_lock:
        job_counter += 1
        jid = job_counter
        base_path_val = request.form.get("base_path","").strip()
        jobs[jid] = {"status":"running","log":[],"progress":0,
                     "type_summary":type_summary,"file_count":len(saved_files),
                     "base_path": base_path_val}

    # Build original_filenames map: relative_path → original client filename
    orig_map = {f.filename.replace("\\", "/"): f.filename.replace("\\", "/")
                for f in request.files.getlist("files") if f.filename}

    # Store original file paths from form data (webkitRelativePath sent as filename)
    original_paths = [f.filename.replace("\\", "/") for f in request.files.getlist("files") if f.filename]

    def _log(t, m): jobs[jid]["log"].append({"type":t,"msg":m})
    def run():
        try:
            _log("info", f"📂 {len(saved_files)} file(s) staged successfully")
            for cat, cnt in type_summary.items():
                _log("info", f"   {cat}: {cnt} file(s)")
            _log("info", "🔍 Running enhanced ransomware analysis (ML + LSTM)...")
            jobs[jid]["progress"] = 10
            _log("info", "🧠 ML ensemble + LSTM deep-learning scoring...")
            jobs[jid]["progress"] = 30
            _log("info", "🗜 Compressing and ECC+AES-256 encrypting...")
            jobs[jid]["progress"] = 60
            result = full_backup(
                staging, uid,
                secure_mode=secure,
                is_upload=True,
                original_filenames=orig_map
            )
            _log("ok", f"✅ Backup of {len(saved_files)} file(s) completed!")
            if secure:
                sp = result.get("secure_path","") if result else ""
                _log("ok", "🔒 Uploaded files moved to hidden secure_storage/ on server.")
                _log("ok", f"📁 Exact path: {sp}")
                jobs[jid]["secure_path"] = sp
                # Also generate delete scripts for device originals
                try:
                    bat_path, sh_path = _generate_delete_script(jid, original_paths, base_path=jobs[jid].get("base_path",""))
                    jobs[jid]["delete_script_ready"] = True
                    _log("warn", f"⚠️  Your ORIGINAL files on this device still exist.")
                    _log("warn", f"📥 Download the DELETE SCRIPT below to wipe originals from your device.")
                except Exception as se:
                    _log("warn", f"⚠️  Could not generate delete script: {se}")
            jobs[jid]["progress"] = 100
            jobs[jid]["status"]   = "done"
        except Exception as e:
            import traceback
            _log("error", f"❌ Backup failed: {e}")
            _log("error", traceback.format_exc())
            jobs[jid]["status"] = "error"

    threading.Thread(target=run, daemon=True).start()
    return jsonify({
        "job_id":       jid,
        "staged_files": len(saved_files),
        "skipped":      skipped,
        "type_summary": type_summary,
    })

@app.route("/api/backup/status/<int:jid>")
def api_backup_status(jid):
    s = jobs.get(jid)
    return jsonify(s) if s else (jsonify({"error":"Not found"}), 404)

# ── Restore ────────────────────────────────────────────────────
@app.route("/api/restore", methods=["POST"])
def api_restore():
    d = request.json
    uid, bid = d.get("user_id"), d.get("backup_id")
    if not uid or not bid:
        return jsonify({"error":"user_id and backup_id required"}), 400
    try:
        restore_backup(bid, uid)
        return jsonify({"success":True,"message":"Restore completed successfully."})
    except Exception as e:
        return jsonify({"success":False,"message":str(e)}), 500

# ── Cloud Settings ─────────────────────────────────────────────
@app.route("/api/cloud-settings", methods=["GET"])
def api_get_cloud_settings():
    uid = request.args.get("user_id", type=int)
    if not uid: return jsonify({"error":"user_id required"}), 400
    from cloud_storage.aws_s3_storage import get_user_cloud_settings
    return jsonify(get_user_cloud_settings(uid))

@app.route("/api/cloud-settings", methods=["POST"])
def api_save_cloud_settings():
    d = request.json
    uid = d.get("user_id")
    if not uid: return jsonify({"error":"user_id required"}), 400
    from cloud_storage.aws_s3_storage import save_user_cloud_settings
    save_user_cloud_settings(
        uid,
        d.get("aws_access_key","").strip(),
        d.get("aws_secret_key","").strip(),
        d.get("bucket_name","").strip(),
        d.get("region","us-east-1").strip()
    )
    return jsonify({"success":True,"message":"Cloud storage settings saved!"})

# ── Quarantine Management ──────────────────────────────────────
@app.route("/api/quarantine/list")
def api_quarantine_list():
    import json
    q_root   = "quarantine"
    sessions = []
    if os.path.isdir(q_root):
        for ts_dir in sorted(os.listdir(q_root), reverse=True):
            manifest_path = os.path.join(q_root, ts_dir, "manifest.json")
            if os.path.exists(manifest_path):
                with open(manifest_path) as mf:
                    data = json.load(mf)
                sessions.append({
                    "quarantine_path": os.path.join(q_root, ts_dir),
                    "timestamp":  data.get("timestamp", ts_dir),
                    "file_count": len(data.get("files", [])),
                    "files":      [e["original"] for e in data.get("files", [])]
                })
    return jsonify(sessions)

@app.route("/api/quarantine/restore", methods=["POST"])
def api_quarantine_restore():
    from backup.ransomware_detection import restore_quarantine
    d     = request.json
    qpath = d.get("quarantine_path","").strip()
    if not qpath or not os.path.isdir(qpath):
        return jsonify({"success":False,"message":"Invalid quarantine path."}), 400
    try:
        restore_quarantine(qpath)
        return jsonify({"success":True,"message":"Files restored from quarantine."})
    except Exception as e:
        return jsonify({"success":False,"message":str(e)}), 500


# ── Delete Script Generator (Secure Upload) ───────────────────
import platform

DELETE_SCRIPTS_DIR = "delete_scripts"

def _generate_delete_script(job_id: int, file_list: list,
                             base_path: str = "") -> tuple:
    """
    Generate delete scripts that remove the ORIGINAL files from the user device.

    file_list : list of relative paths sent by the browser (e.g. quiz/in.html)
    base_path : absolute folder path the user pasted in the UI.
                e.g. C:/Users/Subashini/Desktop/exp/quiz
                Each relative path is joined to it to build the full delete path.
    """
    os.makedirs(DELETE_SCRIPTS_DIR, exist_ok=True)

    def make_abs(fpath):
        if base_path:
            # Strip leading folder name if it matches base_path's last component
            parts = fpath.replace("\\", "/").split("/")
            base_last = os.path.basename(base_path.rstrip("/\\"))
            if parts and parts[0] == base_last:
                parts = parts[1:]
            rel = os.path.join(*parts) if parts else fpath
            return os.path.join(base_path, rel)
        return fpath.replace("/", "\\")

    # ── Windows .bat ─────────────────────────────────────────
    bat_lines = [
        "@echo off",
        "title SecureVault — Secure Delete",
        "echo.",
        "echo  SecureVault — Deleting original files after secure backup",
        "echo  ============================================================",
        "echo.",
    ]
    for fpath in file_list:
        win_path = make_abs(fpath).replace("/", "\\")
        bat_lines += [
            f'if exist "{win_path}" (',
            f'    del /F /Q "{win_path}"',
            f'    echo   Deleted : {win_path}',
            f') else (',
            f'    echo   Not found: {win_path}',
            f')',
        ]
    # Also try to remove the parent folder if empty
    if base_path:
        bat_lines += [
            "echo.",
            f'rmdir /Q "{base_path.rstrip(chr(92))}" 2>nul',
            f'if not exist "{base_path.rstrip(chr(92))}" (',
            f'    echo   Folder removed: {base_path}',
            f') else (',
            f'    echo   Folder not empty — not removed.',
            f')',
        ]
    bat_lines += [
        "echo.",
        "echo  Done! SecureVault has removed the original files from this device.",
        "echo  Use the Restore tab in SecureVault to recover them if needed.",
        "echo.",
        "pause",
    ]
    bat_path = os.path.join(DELETE_SCRIPTS_DIR, f"secure_delete_job{job_id}.bat")
    with open(bat_path, "w", newline="\r\n") as f:
        f.write("\n".join(bat_lines))

    # ── Mac / Linux .sh ──────────────────────────────────────
    sh_lines = [
        "#!/bin/bash",
        "echo ''",
        "echo '  SecureVault — Deleting original files after secure backup'",
        "echo '  ============================================================'",
        "echo ''",
    ]
    for fpath in file_list:
        abs_path = make_abs(fpath)
        sh_lines += [
            f'if [ -f "{abs_path}" ]; then',
            f'    rm -f "{abs_path}"',
            f'    echo "  Deleted : {abs_path}"',
            f'else',
            f'    echo "  Not found: {abs_path}"',
            f'fi',
        ]
    if base_path:
        sh_lines += [
            f'rmdir "{base_path}" 2>/dev/null && echo "  Folder removed." || echo "  Folder not empty."',
        ]
    sh_lines += [
        "echo ''",
        "echo '  Done! Use SecureVault Restore to recover files.'",
    ]
    sh_path = os.path.join(DELETE_SCRIPTS_DIR, f"secure_delete_job{job_id}.sh")
    with open(sh_path, "w") as f:
        f.write("\n".join(sh_lines))
    os.chmod(sh_path, 0o755)

    return bat_path, sh_path


@app.route("/api/backup/delete-script/<int:jid>")
def api_delete_script(jid):
    """Download the Windows .bat delete script for a completed secure upload backup."""
    script_dir = os.path.abspath(DELETE_SCRIPTS_DIR)
    fname = f"secure_delete_job{jid}.bat"
    fpath = os.path.join(script_dir, fname)
    if not os.path.exists(fpath):
        return jsonify({"error": "Script not found. Only generated for secure upload backups."}), 404
    from flask import send_file
    return send_file(fpath, as_attachment=True, download_name=fname,
                     mimetype="application/octet-stream")


@app.route("/api/backup/delete-script-sh/<int:jid>")
def api_delete_script_sh(jid):
    """Download the Mac/Linux .sh delete script."""
    script_dir = os.path.abspath(DELETE_SCRIPTS_DIR)
    fname = f"secure_delete_job{jid}.sh"
    fpath = os.path.join(script_dir, fname)
    if not os.path.exists(fpath):
        return jsonify({"error": "Script not found."}), 404
    from flask import send_file
    return send_file(fpath, as_attachment=True, download_name=fname,
                     mimetype="text/x-sh")

# ── Email Test ────────────────────────────────────────────────
@app.route("/api/test-email", methods=["POST"])
def api_test_email():
    from backup.email_alert import test_email_connection
    result = test_email_connection()
    return jsonify(result)

# ── Error handlers (always return JSON, never HTML) ────────────
@app.errorhandler(404)
def not_found(e):
    return jsonify({"error": "Endpoint not found", "path": request.path}), 404

@app.errorhandler(413)
def too_large(e):
    return jsonify({"error": "File too large. Maximum upload size is 2 GB."}), 413

@app.errorhandler(500)
def server_error(e):
    return jsonify({"error": f"Internal server error: {e}"}), 500

# ── Run ────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("\n" + "="*50)
    print("  SecureVault Backup System")
    print("  Open: http://localhost:5000")
    print("="*50 + "\n")
    app.run(debug=False, port=5000, use_reloader=False)
