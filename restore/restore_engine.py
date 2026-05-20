import os
import hashlib
import shutil
import zipfile
from database.db import create_connection
from backup.encryption import decrypt_file


def generate_integrity_hash(file_path):
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(4096):
            sha256.update(chunk)
    return sha256.hexdigest()


def restore_secure_originals(backup_id, user_id, cursor):
    """
    For SECURE backups: move files back from secure_storage/ to
    their original location on the laptop.
    """
    cursor.execute(
        "SELECT original_path, secure_path FROM secure_files WHERE backup_id=? AND user_id=?",
        (backup_id, user_id)
    )
    records = cursor.fetchall()

    if not records:
        print("No secure files found for this backup.")
        return

    restored = 0
    for original_path, secure_path in records:
        if os.path.exists(secure_path):
            os.makedirs(os.path.dirname(original_path), exist_ok=True)
            shutil.move(secure_path, original_path)
            restored += 1
        else:
            print(f"Warning: secure file not found: {secure_path}")

    print(f"🔓 {restored} original files restored to their original locations.")

    # Clean up empty secure_storage folder for this backup
    secure_dir = os.path.join("secure_storage", str(user_id), str(backup_id))
    if os.path.exists(secure_dir):
        shutil.rmtree(secure_dir, ignore_errors=True)


def restore_backup(backup_id, user_id):
    """
    Restore a backup — only accessible by the user who created it.

    For NORMAL backups: decrypts and extracts files to restored_files/
    For SECURE backups: also moves original files back to their original location.
    """
    conn = create_connection()
    cursor = conn.cursor()

    # Only fetch backups belonging to this user
    cursor.execute("""
        SELECT backup_file, integrity_hash, backup_mode
        FROM backups 
        WHERE id=? AND user_id=?
    """, (backup_id, user_id))

    record = cursor.fetchone()

    if not record:
        print("Backup not found or you do not have permission to restore it.")
        conn.close()
        return

    backup_file, stored_hash, backup_mode = record

    if not backup_file:
        # No encrypted file — but if secure, still restore originals
        if backup_mode == "SECURE":
            print("Restoring original files from secure storage...")
            restore_secure_originals(backup_id, user_id, cursor)
            conn.commit()
        else:
            print("This backup contains no new files.")
        conn.close()
        return

    # Locate encrypted file in user's backup folder
    encrypted_path = os.path.join("backups", str(user_id), backup_file)

    if not os.path.exists(encrypted_path):
        print(f"Encrypted backup file not found: {encrypted_path}")
        conn.close()
        return

    # Integrity check
    current_hash = generate_integrity_hash(encrypted_path)
    if stored_hash != current_hash:
        print("❌ Integrity check failed! Backup may be corrupted.")
        conn.close()
        return

    print("✅ Integrity verified. Restoring...")

    # Decrypt
    zip_file = decrypt_file(encrypted_path)

    # Extract to restored_files/<user_id>/
    restore_dir = os.path.join("restored_files", str(user_id))
    os.makedirs(restore_dir, exist_ok=True)

    with zipfile.ZipFile(zip_file, 'r') as zipf:
        zipf.extractall(restore_dir)

    os.remove(zip_file)  # clean up decrypted zip

    print(f"✅ Backup files restored to: {restore_dir}")

    # If SECURE backup — also move originals back
    if backup_mode == "SECURE":
        print("\n🔓 Secure backup detected. Restoring original files to their locations...")
        restore_secure_originals(backup_id, user_id, cursor)
        conn.commit()

    conn.close()
    print("\n✅ Restore completed successfully.")
