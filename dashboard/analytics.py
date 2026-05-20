from database.db import create_connection


def get_dashboard_data(user_id):
    """
    Return dashboard stats for a specific user only.
    """
    conn = create_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM backups WHERE user_id=?", (user_id,))
    total_backups = cursor.fetchone()[0]

    cursor.execute("SELECT SUM(total_files) FROM backups WHERE user_id=?", (user_id,))
    total_files = cursor.fetchone()[0] or 0

    cursor.execute("SELECT AVG(risk_score) FROM backups WHERE user_id=?", (user_id,))
    avg_risk = cursor.fetchone()[0] or 0

    cursor.execute(
        "SELECT timestamp FROM backups WHERE user_id=? ORDER BY id DESC LIMIT 1",
        (user_id,)
    )
    last_backup = cursor.fetchone()
    last_backup_time = last_backup[0] if last_backup else "No backups yet"

    cursor.execute(
        "SELECT COUNT(*) FROM backups WHERE user_id=? AND backup_mode='SECURE'",
        (user_id,)
    )
    secure_backups = cursor.fetchone()[0]

    conn.close()

    return {
        "total_backups": total_backups,
        "total_files": total_files,
        "average_risk": round(avg_risk, 2),
        "last_backup": last_backup_time,
        "secure_backups": secure_backups
    }
