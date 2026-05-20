import tkinter as tk
from tkinter import filedialog

from database.db import initialize_database, create_connection
from auth.auth import register_user, login_user
from backup.backup_engine import full_backup
from restore.restore_engine import restore_backup
from dashboard.analytics import get_dashboard_data

initialize_database()

print("=" * 40)
print("  Intelligent Hybrid Backup System")
print("=" * 40)
print("1. Register")
print("2. Login")

choice = input("Select option: ")

if choice == "1":
    username = input("Enter username: ")
    password = input("Enter password: ")
    register_user(username, password)

elif choice == "2":
    username = input("Enter username: ")
    password = input("Enter password: ")

    user_id = login_user(username, password)

    if user_id:

        while True:
            print("\n" + "=" * 40)
            print("  Main Menu")
            print("=" * 40)
            print("1. Start Backup")
            print("2. Restore Backup")
            print("3. View Dashboard")
            print("4. Logout")
            option = input("Choose option: ")

            # ─── BACKUP ──────────────────────────────
            if option == "1":
                root = tk.Tk()
                root.attributes('-topmost', True)
                root.withdraw()
                folder = filedialog.askdirectory(title="Select Folder to Backup")

                if folder:
                    print(f"\nSelected Folder: {folder}")

                    # Ask user: Normal or Secure backup?
                    print("\nBackup Mode:")
                    print("  1. Normal  — backup files, originals stay in place")
                    print("  2. Secure  — backup files, originals MOVED to secure storage")
                    print("             (original folder will appear empty for security)")
                    mode_choice = input("Choose mode (1/2): ").strip()

                    secure_mode = (mode_choice == "2")

                    if secure_mode:
                        confirm = input(
                            "\n⚠️  SECURE MODE: Original files will be moved out of their folder.\n"
                            "   They will be invisible until you restore. Continue? (yes/no): "
                        ).strip().lower()
                        if confirm != "yes":
                            print("Backup cancelled.")
                        else:
                            full_backup(folder, user_id, secure_mode=True)
                    else:
                        full_backup(folder, user_id, secure_mode=False)
                else:
                    print("No folder selected.")

            # ─── RESTORE ─────────────────────────────
            elif option == "2":
                conn = create_connection()
                cursor = conn.cursor()

                # Only show THIS user's backups
                cursor.execute(
                    "SELECT id, timestamp, backup_mode, total_files FROM backups WHERE user_id=? ORDER BY id DESC",
                    (user_id,)
                )
                backups = cursor.fetchall()
                conn.close()

                if not backups:
                    print("No backups available for your account.")
                else:
                    print("\nYour Backups:")
                    print(f"{'ID':<6} {'Timestamp':<22} {'Mode':<8} {'Files'}")
                    print("-" * 50)
                    for b in backups:
                        print(f"{b[0]:<6} {b[1]:<22} {b[2]:<8} {b[3]}")

                    backup_id = int(input("\nEnter Backup ID to restore: "))
                    restore_backup(backup_id, user_id)

            # ─── DASHBOARD ───────────────────────────
            elif option == "3":
                data = get_dashboard_data(user_id)
                print("\n" + "=" * 40)
                print("  Dashboard")
                print("=" * 40)
                print(f"Total Backups      : {data['total_backups']}")
                print(f"Secure Backups     : {data['secure_backups']}")
                print(f"Total Files Backed : {data['total_files']}")
                print(f"Average Risk Score : {data['average_risk']}")
                print(f"Last Backup Time   : {data['last_backup']}")

            # ─── LOGOUT ──────────────────────────────
            elif option == "4":
                print("Logged out.")
                break

            else:
                print("Invalid option.")

    else:
        print("Login failed.")
