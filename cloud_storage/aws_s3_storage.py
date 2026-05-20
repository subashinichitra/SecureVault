import boto3
import os
from database.db import create_connection


def get_user_s3_client(user_id):
    """
    Get an S3 client using THIS user's own AWS credentials and bucket.
    Each user must configure their own S3 bucket in Settings.
    Returns (s3_client, bucket_name) or (None, None) if not configured.
    """
    conn = create_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT aws_access_key, aws_secret_key, bucket_name, region
        FROM user_cloud_settings WHERE user_id=?
    """, (user_id,))
    row = cursor.fetchone()
    conn.close()

    if not row or not row[0] or not row[2]:
        print(f"⚠ User {user_id} has not configured their S3 bucket in Settings.")
        return None, None

    access_key, secret_key, bucket_name, region = row
    s3 = boto3.client(
        "s3",
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        region_name=region or "us-east-1"
    )
    return s3, bucket_name


def upload_to_s3(file_path, user_id):
    """
    Upload to this user's own S3 bucket.
    Uses the user's personal AWS credentials stored in Settings.
    """
    s3, bucket_name = get_user_s3_client(user_id)
    if not s3:
        print("☁ S3 upload skipped — user has not configured cloud storage.")
        return None
    try:
        file_name = os.path.basename(file_path)
        s3.upload_file(file_path, bucket_name, file_name)
        print(f"☁ Uploaded to user's S3 bucket [{bucket_name}]: {file_name}")
        return file_name
    except Exception as e:
        print(f"S3 upload failed: {e}")
        return None


def download_from_s3(file_name, download_path, user_id):
    """
    Download from this user's own S3 bucket only.
    """
    s3, bucket_name = get_user_s3_client(user_id)
    if not s3:
        print("☁ S3 download skipped — user has not configured cloud storage.")
        return False
    try:
        s3.download_file(bucket_name, file_name, download_path)
        print(f"☁ Downloaded from user's S3 bucket [{bucket_name}]: {file_name}")
        return True
    except Exception as e:
        print(f"S3 download failed: {e}")
        return False


def save_user_cloud_settings(user_id, access_key, secret_key, bucket_name, region):
    """Save or update a user's personal S3 settings."""
    conn = create_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO user_cloud_settings (user_id, aws_access_key, aws_secret_key, bucket_name, region)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(user_id) DO UPDATE SET
            aws_access_key=excluded.aws_access_key,
            aws_secret_key=excluded.aws_secret_key,
            bucket_name=excluded.bucket_name,
            region=excluded.region
    """, (user_id, access_key, secret_key, bucket_name, region))
    conn.commit()
    conn.close()


def get_user_cloud_settings(user_id):
    """Get user's saved S3 settings (without secret key for display)."""
    conn = create_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT bucket_name, region FROM user_cloud_settings WHERE user_id=?
    """, (user_id,))
    row = cursor.fetchone()
    conn.close()
    if row:
        return {"bucket_name": row[0], "region": row[1], "configured": True}
    return {"bucket_name": "", "region": "", "configured": False}
