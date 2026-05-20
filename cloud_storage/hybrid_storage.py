import os
import shutil

CLOUD_FOLDER = "cloud_storage"

def upload_to_cloud(file_path):
    try:
        if not os.path.exists(CLOUD_FOLDER):
            os.makedirs(CLOUD_FOLDER)

        file_name = os.path.basename(file_path)
        destination = os.path.join(CLOUD_FOLDER, file_name)

        shutil.copy2(file_path, destination)

        print(f"☁ Backup uploaded to cloud: {destination}")

    except Exception as e:
        print("Cloud upload failed:", e)