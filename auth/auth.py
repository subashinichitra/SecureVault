import hashlib
from database.db import create_connection


def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


def register_user(username, password):
    conn = create_connection()
    cursor = conn.cursor()
    hashed = hash_password(password)
    try:
        cursor.execute("INSERT INTO users (username, password) VALUES (?, ?)",
                       (username, hashed))
        conn.commit()
        print("User registered successfully.")
    except:
        print("Username already exists.")
    conn.close()


def login_user(username, password):
    """
    Returns user_id (integer) on success, or None on failure.
    """
    conn = create_connection()
    cursor = conn.cursor()
    hashed = hash_password(password)
    cursor.execute(
        "SELECT id FROM users WHERE username=? AND password=?",
        (username, hashed)
    )
    user = cursor.fetchone()
    conn.close()

    if user:
        print(f"Login successful. Welcome, {username}!")
        return user[0]  # return user_id
    else:
        print("Invalid credentials.")
        return None
