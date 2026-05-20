import sqlite3

DB_NAME = "backup_system.db"


def create_connection():
    conn = sqlite3.connect(DB_NAME)
    return conn


def initialize_database():
    conn = create_connection()
    cursor = conn.cursor()

    # Users table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT
        )
    """)

    # Backup metadata table — user_id added for multi-user isolation
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS backups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            folder_path TEXT,
            backup_type TEXT,
            backup_mode TEXT DEFAULT 'NORMAL',
            total_files INTEGER,
            new_files INTEGER,
            backup_file TEXT,
            integrity_hash TEXT,
            risk_score INTEGER,
            secure_storage_path TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # File hash table — scoped per user
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS file_hashes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            file_path TEXT,
            hash TEXT,
            UNIQUE(user_id, hash),
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # Secure storage tracking — original path → secure path mapping
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS secure_files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            backup_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            original_path TEXT,
            secure_path TEXT,
            FOREIGN KEY (backup_id) REFERENCES backups(id),
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # Per-user cloud storage settings
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS user_cloud_settings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER UNIQUE NOT NULL,
            aws_access_key TEXT,
            aws_secret_key TEXT,
            bucket_name TEXT,
            region TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    conn.commit()
    conn.close()


if __name__ == "__main__":
    initialize_database()
