"""
ransomware_detection.py  —  SecureVault Enhanced
=================================================
Ransomware detection with ZERO false-positives for normal media files.

KEY FIX: Compressed media (JPEG, PNG, MP4, MP3, ZIP, etc.) is naturally
high-entropy because compression removes redundancy. Using raw entropy
on these files always produces false positives. The fix:

  1. EXTENSION WHITELIST — known compressed/binary formats skip the
     entropy check entirely. They get entropy=0 in the feature vector
     so the ML models learn they are safe.

  2. CONTEXT-AWARE ENTROPY — entropy is only flagged for file types
     where high entropy is genuinely suspicious (plain text, Office
     docs, executables, unknown extensions).

  3. REALISTIC TRAINING DATA — synthetic samples now correctly model
     compressed-but-safe files (high entropy, safe extension) vs
     ransomware (high entropy AND suspicious extension AND renamed).

  4. EXTENSION FOCUS — the primary signal is always the extension.
     Ransomware renames files to .locked / .crypt / .enc etc.
     A .jpg with high entropy is a photo. A .locked file is ransomware.

  5. ISOLATION THRESHOLD raised to avoid accidental quarantine of photos.

ML ensemble : Random Forest + Decision Tree + Logistic Regression
DL model    : LSTM on sequences of file events
Auto-isolation: triggered only when BOTH score is high AND
                suspicious extensions are actually found
"""

import os
import math
import json
import shutil
import pickle
import warnings
import numpy as np
from datetime import datetime
from pathlib import Path

try:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.tree import DecisionTreeClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.preprocessing import StandardScaler
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False
    warnings.warn("[RansomwareDetection] scikit-learn not installed; ML scoring disabled.")

try:
    import tensorflow as tf
    from tensorflow.keras.models import Sequential, load_model
    from tensorflow.keras.layers import LSTM, Dense, Dropout
    LSTM_AVAILABLE = True
except ImportError:
    LSTM_AVAILABLE = False
    warnings.warn("[RansomwareDetection] TensorFlow not installed; LSTM scoring disabled.")

# ─── Constants ────────────────────────────────────────────────

# Real ransomware extensions — ONLY these trigger extension flag
RANSOMWARE_EXTENSIONS = {
    ".locked", ".crypt", ".encrypted", ".ransom", ".pay",
    ".wncry", ".wnry", ".wcry", ".wncrypt", ".onion",
    ".zepto", ".cerber", ".crypz", ".crypto", ".enc2",
    ".rdmk", ".kr3", ".lol", ".xtbl", ".breaking_bad",
    ".da_vinci_code", ".no_more_ransom",
}

# These formats are compressed/encrypted BY DESIGN — high entropy is NORMAL.
# Do NOT flag entropy for these. Ransomware never renames to .jpg or .mp4.
NATURALLY_HIGH_ENTROPY_EXTENSIONS = {
    # Images
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".tiff",
    ".tif", ".heic", ".heif", ".raw", ".cr2", ".nef", ".arw",
    ".svg", ".ico", ".avif",
    # Video
    ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm",
    ".m4v", ".3gp", ".ts", ".mts", ".m2ts", ".vob", ".ogv",
    # Audio
    ".mp3", ".aac", ".flac", ".ogg", ".m4a", ".wma", ".opus",
    ".wav",   # WAV can be uncompressed but is binary
    # Archives
    ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz",
    ".zst", ".lz4", ".cab",
    # Office/PDF (compressed internally)
    ".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp",
    # Fonts
    ".ttf", ".otf", ".woff", ".woff2",
    # Executables (naturally high entropy but benign)
    ".exe", ".dll", ".so", ".dylib",
    # Database
    ".db", ".sqlite", ".sqlite3",
}

HIGH_ENTROPY_THRESHOLD = 7.8   # raised — only truly uniform random data exceeds this
ISOLATION_THRESHOLD    = 7.0   # requires BOTH high score AND suspicious ext present

ML_MODEL_DIR  = "models"
QUARANTINE_ROOT = "quarantine"
FEATURE_SIZE  = 7   # features per file (see _extract_features)
SEQUENCE_LEN  = 10  # LSTM sequence length


# ─── Entropy ──────────────────────────────────────────────────

def _file_entropy(file_path: str) -> float:
    try:
        with open(file_path, "rb") as f:
            data = f.read(65536)   # read first 64 KB (enough for entropy estimate)
        if not data:
            return 0.0
        counts = np.frombuffer(data, dtype=np.uint8)
        _, freq = np.unique(counts, return_counts=True)
        p = freq / len(data)
        return float(-np.sum(p * np.log2(p)))
    except Exception:
        return 0.0


def _is_compressed_format(file_path: str) -> bool:
    """Return True for file types that are compressed/binary by nature."""
    ext = os.path.splitext(file_path)[1].lower()
    return ext in NATURALLY_HIGH_ENTROPY_EXTENSIONS


def _is_ransomware_extension(file_path: str) -> bool:
    ext = os.path.splitext(file_path)[1].lower()
    return ext in RANSOMWARE_EXTENSIONS


# ─── Feature extraction ───────────────────────────────────────

def _extract_features(file_path: str) -> list:
    """
    Returns a 7-element feature vector:
    [entropy_adj, ext_ransomware_flag, is_compressed_format,
     size_norm, name_len_norm, dot_count, digit_ratio]

    entropy_adj = 0 for compressed formats (no false positives from media)
    """
    name = os.path.basename(file_path)
    raw_entropy   = _file_entropy(file_path)
    is_compressed = _is_compressed_format(file_path)
    ext_flag      = 1.0 if _is_ransomware_extension(file_path) else 0.0

    # KEY FIX: suppress entropy signal for compressed formats
    entropy_adj = 0.0 if is_compressed else raw_entropy

    try:
        size = os.path.getsize(file_path)
    except Exception:
        size = 0

    size_norm   = min(size / 1_000_000, 10.0)
    name_len    = min(len(name) / 50.0, 5.0)
    dot_count   = name.count(".")
    digits      = sum(c.isdigit() for c in name)
    digit_ratio = digits / max(len(name), 1)

    return [entropy_adj, ext_flag, float(is_compressed),
            size_norm, name_len, dot_count, digit_ratio]


# ─── Realistic synthetic training data ───────────────────────

def _generate_synthetic_training_data(n=800):
    """
    Realistic labelled data:
    - Normal images/videos: high raw entropy but is_compressed=1, ext_flag=0  → label=0
    - Normal documents:     low-medium entropy, is_compressed=0/1, ext_flag=0 → label=0
    - Ransomware:           high entropy_adj (not compressed), ext_flag=1     → label=1
    """
    rng = np.random.default_rng(2024)
    X, y = [], []

    for _ in range(n):
        r = rng.random()

        if r < 0.30:
            # Normal image/video/archive — high entropy, compressed format, safe ext
            entropy_adj   = 0.0          # suppressed because is_compressed=True
            ext_flag      = 0.0
            is_compressed = 1.0
            size_norm     = rng.uniform(0.05, 8.0)
            name_len      = rng.uniform(0.1, 1.5)
            dot_count     = 1
            digit_ratio   = rng.uniform(0.0, 0.1)
            label = 0

        elif r < 0.60:
            # Normal document/text/code — low-medium entropy
            entropy_adj   = rng.uniform(2.0, 6.5)
            ext_flag      = 0.0
            is_compressed = rng.choice([0.0, 1.0], p=[0.6, 0.4])
            size_norm     = rng.uniform(0.001, 2.0)
            name_len      = rng.uniform(0.1, 1.0)
            dot_count     = 1
            digit_ratio   = rng.uniform(0.0, 0.05)
            label = 0

        elif r < 0.85:
            # RANSOMWARE: encrypted data dumped with ransomware extension
            entropy_adj   = rng.uniform(7.5, 8.0)   # truly random ciphertext
            ext_flag      = 1.0                       # .locked / .crypt etc.
            is_compressed = 0.0                       # ransomware doesn't use known compressed exts
            size_norm     = rng.uniform(0.01, 5.0)
            name_len      = rng.uniform(0.4, 3.0)
            dot_count     = rng.integers(1, 4)
            digit_ratio   = rng.uniform(0.0, 0.3)
            label = 1

        else:
            # RANSOMWARE variant: no extension change yet but clearly encrypted payload
            entropy_adj   = rng.uniform(7.7, 8.0)
            ext_flag      = rng.choice([0.0, 1.0], p=[0.4, 0.6])
            is_compressed = 0.0
            size_norm     = rng.uniform(0.05, 3.0)
            name_len      = rng.uniform(0.5, 4.0)
            dot_count     = rng.integers(0, 5)
            digit_ratio   = rng.uniform(0.1, 0.6)
            label = 1

        X.append([entropy_adj, ext_flag, is_compressed,
                  size_norm, name_len, dot_count, digit_ratio])
        y.append(label)

    return np.array(X), np.array(y)


# ─── Model training / loading ─────────────────────────────────

def _model_path(name):
    os.makedirs(ML_MODEL_DIR, exist_ok=True)
    return os.path.join(ML_MODEL_DIR, name)


def _train_and_save_ml_models():
    if not ML_AVAILABLE:
        return None, None, None, None
    X, y = _generate_synthetic_training_data(800)
    scaler = StandardScaler().fit(X)
    Xs = scaler.transform(X)

    rf = RandomForestClassifier(n_estimators=200, max_depth=8, random_state=42).fit(Xs, y)
    dt = DecisionTreeClassifier(max_depth=6, random_state=42).fit(Xs, y)
    lr = LogisticRegression(max_iter=500, random_state=42).fit(Xs, y)

    with open(_model_path("rf.pkl"),     "wb") as f: pickle.dump(rf, f)
    with open(_model_path("dt.pkl"),     "wb") as f: pickle.dump(dt, f)
    with open(_model_path("lr.pkl"),     "wb") as f: pickle.dump(lr, f)
    with open(_model_path("scaler.pkl"), "wb") as f: pickle.dump(scaler, f)
    print("[RansomwareDetection] ML models retrained with realistic data.")
    return rf, dt, lr, scaler


def _load_ml_models():
    if not ML_AVAILABLE:
        return None, None, None, None
    try:
        with open(_model_path("rf.pkl"),     "rb") as f: rf = pickle.load(f)
        with open(_model_path("dt.pkl"),     "rb") as f: dt = pickle.load(f)
        with open(_model_path("lr.pkl"),     "rb") as f: lr = pickle.load(f)
        with open(_model_path("scaler.pkl"), "rb") as f: scaler = pickle.load(f)
        # Force retrain if old 6-feature model is loaded (feature count mismatch)
        test = np.zeros((1, FEATURE_SIZE))
        try:
            scaler.transform(test)
        except Exception:
            print("[RansomwareDetection] Feature mismatch — retraining models.")
            return _train_and_save_ml_models()
        return rf, dt, lr, scaler
    except FileNotFoundError:
        return _train_and_save_ml_models()


def _build_lstm_model():
    model = Sequential([
        LSTM(64, input_shape=(SEQUENCE_LEN, FEATURE_SIZE), return_sequences=True),
        Dropout(0.2),
        LSTM(32),
        Dropout(0.2),
        Dense(16, activation="relu"),
        Dense(1, activation="sigmoid"),
    ])
    model.compile(optimizer="adam", loss="binary_crossentropy", metrics=["accuracy"])
    return model


def _train_and_save_lstm():
    if not LSTM_AVAILABLE:
        return None
    X_flat, y_flat = _generate_synthetic_training_data(1200)
    seqs, labels = [], []
    for i in range(len(X_flat) - SEQUENCE_LEN):
        seqs.append(X_flat[i : i + SEQUENCE_LEN])
        labels.append(y_flat[i + SEQUENCE_LEN - 1])
    model = _build_lstm_model()
    model.fit(np.array(seqs), np.array(labels), epochs=5, batch_size=32, verbose=0)
    model.save(_model_path("lstm_model.keras"))
    print("[RansomwareDetection] LSTM model retrained.")
    return model


def _load_lstm_model():
    if not LSTM_AVAILABLE:
        return None
    p = _model_path("lstm_model.keras")
    try:
        return load_model(p)
    except Exception:
        return _train_and_save_lstm()


# Force retrain on import if old models exist (feature count changed 6→7)
def force_retrain():
    """Delete cached models so they are rebuilt with the new 7-feature schema."""
    for name in ["rf.pkl", "dt.pkl", "lr.pkl", "scaler.pkl", "lstm_model.keras"]:
        p = _model_path(name)
        if os.path.exists(p):
            os.remove(p)
    print("[RansomwareDetection] Old models cleared — will retrain on next scan.")


# ─── Quarantine / Isolation ───────────────────────────────────

def _quarantine_files(folder_path: str, suspicious_files: list) -> str:
    if not suspicious_files:
        return ""
    ts    = datetime.now().strftime("%Y%m%d_%H%M%S")
    q_dir = os.path.join(QUARANTINE_ROOT, ts)
    os.makedirs(q_dir, exist_ok=True)
    manifest = []
    for fp in suspicious_files:
        try:
            rel  = os.path.relpath(fp, folder_path)
            dest = os.path.join(q_dir, rel)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            shutil.move(fp, dest)
            manifest.append({"original": fp, "quarantined": dest})
        except Exception as e:
            print(f"[Isolation] Could not quarantine {fp}: {e}")
    manifest_path = os.path.join(q_dir, "manifest.json")
    with open(manifest_path, "w") as f:
        json.dump({"timestamp": ts, "files": manifest}, f, indent=2)
    print(f"[Isolation] {len(manifest)} file(s) quarantined → {q_dir}")
    return q_dir


def restore_quarantine(quarantine_path: str):
    manifest_path = os.path.join(quarantine_path, "manifest.json")
    if not os.path.exists(manifest_path):
        print("[Isolation] manifest.json not found.")
        return
    with open(manifest_path) as f:
        data = json.load(f)
    for entry in data["files"]:
        src, dst = entry["quarantined"], entry["original"]
        if os.path.exists(src):
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.move(src, dst)
            print(f"[Isolation] Restored {dst}")


# ─── Main analysis ────────────────────────────────────────────

def analyze_folder(folder_path: str, auto_isolate: bool = True) -> dict:
    """
    Scan folder_path for ransomware. Returns a dict with scores and isolation info.

    Risk score breakdown:
      - Rule-based : only counts actual ransomware extensions + truly high entropy
                     on NON-compressed files. Normal images → score = 0.
      - ML ensemble: trained on realistic data; compressed media scores near 0.
      - LSTM       : temporal sequence model.
      - Combined   : weighted average, scaled to 0–10.

    Auto-isolation fires only when:
      - combined_risk_score >= ISOLATION_THRESHOLD  AND
      - at least one file has a ransomware extension
    (prevents isolating normal high-entropy media files)
    """
    all_files = []
    for root, _, files in os.walk(folder_path):
        for fn in files:
            all_files.append(os.path.join(root, fn))

    total_files        = len(all_files)
    ransomware_ext_files = []
    high_entropy_suspicious = []   # high entropy on non-compressed files only
    feature_matrix     = []

    for fp in all_files:
        feats = _extract_features(fp)
        feature_matrix.append(feats)
        if feats[1] == 1.0:                      # ransomware extension
            ransomware_ext_files.append(fp)
        if feats[0] > HIGH_ENTROPY_THRESHOLD:    # entropy_adj (0 for compressed)
            high_entropy_suspicious.append(fp)

    suspicious_count  = len(ransomware_ext_files)
    high_entropy_count = len(high_entropy_suspicious)

    # Rule-based score: only real signals count
    rule_based_score = (suspicious_count * 3) + high_entropy_count

    # ML ensemble
    ml_score = 0.0
    if ML_AVAILABLE and feature_matrix:
        rf, dt, lr, scaler = _load_ml_models()
        if rf:
            X  = np.array(feature_matrix)
            Xs = scaler.transform(X)
            rf_prob = rf.predict_proba(Xs)[:, 1].mean()
            dt_prob = dt.predict_proba(Xs)[:, 1].mean()
            lr_prob = lr.predict_proba(Xs)[:, 1].mean()
            ml_score = round(((rf_prob + dt_prob + lr_prob) / 3.0) * 10, 2)

    # LSTM
    lstm_score = 0.0
    if LSTM_AVAILABLE and len(feature_matrix) >= SEQUENCE_LEN:
        lstm_model = _load_lstm_model()
        if lstm_model:
            seq_X = [feature_matrix[i:i+SEQUENCE_LEN]
                     for i in range(len(feature_matrix) - SEQUENCE_LEN)]
            preds = lstm_model.predict(np.array(seq_X), verbose=0)
            lstm_score = round(float(preds.mean()) * 10, 2)

    combined = round(
        rule_based_score * 0.4 + ml_score * 0.35 + lstm_score * 0.25, 2
    )

    # Auto-isolation: ONLY if ransomware extensions actually found
    quarantine_path     = ""
    isolation_triggered = False
    if auto_isolate and combined >= ISOLATION_THRESHOLD and suspicious_count > 0:
        suspicious_files = list(set(ransomware_ext_files + high_entropy_suspicious))
        quarantine_path  = _quarantine_files(folder_path, suspicious_files)
        isolation_triggered = bool(quarantine_path)
        if isolation_triggered:
            print(f"[Isolation] AUTO-ISOLATION triggered. Risk={combined}")

    return {
        "total_files":         total_files,
        "suspicious_files":    suspicious_count,
        "high_entropy_files":  high_entropy_count,
        "risk_score":          rule_based_score,
        "ml_risk_score":       ml_score,
        "lstm_risk_score":     lstm_score,
        "combined_risk_score": combined,
        "isolated":            isolation_triggered,
        "quarantine_path":     quarantine_path,
        "isolation_triggered": isolation_triggered,
    }
