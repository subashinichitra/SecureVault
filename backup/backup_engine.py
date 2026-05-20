"""
backup_engine.py  —  SecureVault Enhanced
==========================================
Handles FULL and INCREMENTAL backups for both:
  (A) Folder-path mode  — user provides a server-accessible path
  (B) Upload mode       — files uploaded via browser to uploads_staging/

SECURE MODE behaviour:
  Folder-path mode : original files are MOVED to secure_storage/ and
                     disappear from their original location on disk.
  Upload mode      : staged copies are MOVED to secure_storage/ after
                     backup — identical to folder-path behaviour.
                     A delete script is generated so the user can also
                     wipe originals from their own device.
"""

import os
import hashlib
import shutil
import zipfile
from datetime import datetime

from database.db import create_connection
from backup.encryption import encrypt_file
from backup.ransomware_detection import analyze_folder
from backup.email_alert import send_alert
from cloud_storage.aws_s3_storage import upload_to_s3

# Always use an absolute path so secure_storage is always findable
BASE_DIR          = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SECURE_STORAGE_DIR = os.path.join(BASE_DIR, "secure_storage")


# ─── Helpers ──────────────────────────────────────────────────

def determine_backup_mode(cursor, user_id, force_backup=False):
    if force_backup:
        return "FULL"
    cursor.execute(
        "SELECT backup_type FROM backups WHERE user_id=? ORDER BY id DESC LIMIT 1",
        (user_id,)
    )
    last = cursor.fetchone()
    return "FULL" if not last else "INCREMENTAL"


def generate_file_hash(file_path):
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(65536):
            sha256.update(chunk)
    return sha256.hexdigest()


def apply_retention_policy(user_id, keep_last=5):
    backup_dir = os.path.join(BASE_DIR, "backups", str(user_id))
    if not os.path.exists(backup_dir):
        return
    backups = sorted(os.listdir(backup_dir))
    if len(backups) > keep_last:
        for item in backups[:-keep_last]:
            item_path = os.path.join(backup_dir, item)
            if os.path.isdir(item_path):
                shutil.rmtree(item_path)
            elif os.path.isfile(item_path):
                os.remove(item_path)
            print(f"[Retention] Deleted old backup: {item}")


def compress_backup_folder(folder_path):
    zip_path = folder_path + ".zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zipf:
        for root, dirs, files in os.walk(folder_path):
            for file in files:
                file_path    = os.path.join(root, file)
                relative_path = os.path.relpath(file_path, folder_path)
                zipf.write(file_path, relative_path)
    shutil.rmtree(folder_path)
    return zip_path


def generate_integrity_hash(file_path):
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(65536):
            sha256.update(chunk)
    return sha256.hexdigest()


def _move_to_secure_storage(source_dir, backup_id, user_id, cursor,
                              display_prefix=""):
    """
    Move every file under source_dir into:
        secure_storage/<user_id>/<backup_id>/
    Records each move in the secure_files DB table.
    Works for both folder-path mode and upload mode.
    """
    secure_dir = os.path.join(SECURE_STORAGE_DIR, str(user_id), str(backup_id))
    os.makedirs(secure_dir, exist_ok=True)
    moved = 0

    for root, dirs, files in os.walk(source_dir, topdown=False):
        for file in files:
            src = os.path.join(root, file)
            rel = os.path.relpath(src, source_dir)
            dst = os.path.join(secure_dir, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.move(src, dst)
            # original_path shown in DB / restore UI
            orig_display = os.path.join(display_prefix, rel) if display_prefix else src
            cursor.execute(
                """INSERT INTO secure_files
                   (backup_id, user_id, original_path, secure_path)
                   VALUES (?, ?, ?, ?)""",
                (backup_id, user_id, orig_display, dst)
            )
            moved += 1

    # Remove now-empty source directory tree
    try:
        shutil.rmtree(source_dir)
        parent = os.path.dirname(source_dir)
        if os.path.isdir(parent) and not os.listdir(parent):
            os.rmdir(parent)
    except Exception as e:
        print(f"[SecureMode] Cleanup warning: {e}")

    print(f"[SecureMode] {moved} file(s) moved → {secure_dir}")
    return secure_dir


# ─── MAIN BACKUP FUNCTION ─────────────────────────────────────

def full_backup(folder_path, user_id, secure_mode=False,
                is_upload=False, original_filenames=None):
    """
    Parameters
    ----------
    folder_path        : directory to back up (staging dir for upload mode)
    user_id            : authenticated user id
    secure_mode        : if True, hide originals after successful backup
    is_upload          : True when called from /api/backup/upload
    original_filenames : unused (kept for API compat)
    """
    if original_filenames is None:
        original_filenames = {}

    conn   = create_connection()
    cursor = conn.cursor()

    total_files    = 0
    new_files      = 0
    integrity_hash = None
    encrypted_file = None

    # ── Ransomware Detection ──────────────────────────────────
    print("\n[SecureVault] Running enhanced ransomware analysis...")
    detection  = analyze_folder(folder_path, auto_isolate=True)
    risk_score = detection["combined_risk_score"]

    print("─" * 50)
    print("  Ransomware Analysis Report")
    print("─" * 50)
    print(f"  Total Files         : {detection['total_files']}")
    print(f"  Suspicious Ext      : {detection['suspicious_files']}")
    print(f"  High-Entropy Files  : {detection['high_entropy_files']}")
    print(f"  Rule-Based Score    : {detection['risk_score']}")
    print(f"  ML Ensemble Score   : {detection['ml_risk_score']}  (RF + DT + LR)")
    print(f"  LSTM Score          : {detection['lstm_risk_score']}")
    print(f"  Combined Risk Score : {risk_score}")
    if detection["isolation_triggered"]:
        print(f"  AUTO-ISOLATION      : YES  => {detection['quarantine_path']}")
    print("─" * 50)

    force_backup = False
    if risk_score > 4:
        print("HIGH RANSOMWARE RISK DETECTED — emergency backup triggered.")
        force_backup = True
        send_alert(
            subject="Ransomware Risk Detected!",
            message=(
                f"High ransomware risk detected!\n"
                f"Combined Risk Score : {risk_score}\n"
                f"ML Score            : {detection['ml_risk_score']}\n"
                f"LSTM Score          : {detection['lstm_risk_score']}\n"
                f"Source              : {folder_path}\n"
                f"Time                : {datetime.now()}\n"
                f"Isolation triggered : {detection['isolation_triggered']}\n"
                f"Emergency backup triggered."
            )
        )

    backup_type  = determine_backup_mode(cursor, user_id, force_backup)
    source_label = "(uploaded files)" if is_upload else folder_path
    print(f"Backup Type  : {backup_type}")
    print(f"Backup Mode  : {'SECURE' if secure_mode else 'NORMAL'}")
    print(f"Source       : {source_label}")

    # ── Copy files into backup_root ───────────────────────────
    timestamp       = datetime.now().strftime("%Y%m%d_%H%M%S")
    user_backup_dir = os.path.join(BASE_DIR, "backups", str(user_id))
    backup_root     = os.path.join(user_backup_dir, f"backup_{timestamp}")
    os.makedirs(backup_root, exist_ok=True)

    for root, dirs, files in os.walk(folder_path):
        for file in files:
            file_path = os.path.join(root, file)
            try:
                total_files += 1
                file_hash    = generate_file_hash(file_path)
                cursor.execute(
                    "SELECT id FROM file_hashes WHERE user_id=? AND hash=?",
                    (user_id, file_hash)
                )
                if not cursor.fetchone():
                    relative_path = os.path.relpath(file_path, folder_path)
                    backup_path   = os.path.join(backup_root, relative_path)
                    os.makedirs(os.path.dirname(backup_path), exist_ok=True)
                    shutil.copy2(file_path, backup_path)
                    cursor.execute(
                        "INSERT INTO file_hashes (user_id, file_path, hash) VALUES (?, ?, ?)",
                        (user_id, file_path, file_hash)
                    )
                    new_files += 1
            except Exception as e:
                print(f"[Backup] Error processing {file_path}: {e}")

    # ── Compress + ECC-AES Encrypt ───────────────────────────
    if new_files > 0 or force_backup:
        zip_file       = compress_backup_folder(backup_root)
        encrypted_file = encrypt_file(zip_file)
        integrity_hash = generate_integrity_hash(encrypted_file)
    else:
        shutil.rmtree(backup_root)

    # ── Record backup in DB ───────────────────────────────────
    db_folder_path = "Uploaded Files" if is_upload else folder_path

    cursor.execute("""
        INSERT INTO backups
        (user_id, folder_path, backup_type, backup_mode,
         total_files, new_files, backup_file, integrity_hash, risk_score)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        user_id, db_folder_path, backup_type,
        "SECURE" if secure_mode else "NORMAL",
        total_files, new_files,
        os.path.basename(encrypted_file) if encrypted_file else None,
        integrity_hash, risk_score
    ))

    backup_id = cursor.lastrowid
    conn.commit()

    # ── Secure Mode: move originals to secure_storage/ ───────
    if secure_mode:
        _move_to_secure_storage(
            source_dir     = folder_path,   # staging dir for upload, real dir for folder
            backup_id      = backup_id,
            user_id        = user_id,
            cursor         = cursor,
            display_prefix = ""
        )
        conn.commit()

    conn.close()
    apply_retention_policy(user_id, keep_last=5)

    secure_path = os.path.join(SECURE_STORAGE_DIR, str(user_id), str(backup_id))

    print("\n[SecureVault] Backup Completed")
    print(f"  Total Files Scanned : {total_files}")
    print(f"  New Files Stored    : {new_files}")

    if encrypted_file:
        print(f"  Encrypted Backup    : {encrypted_file}  (ECC+AES hybrid)")
        upload_to_s3(encrypted_file, user_id)
    else:
        print("  No new files to backup.")

    if secure_mode:
        print(f"  [Secure] Files hidden in  : {secure_path}")
        print(f"  [Secure] Use Restore tab to recover them.")

    return {"backup_id": backup_id, "secure_path": secure_path if secure_mode else None}
