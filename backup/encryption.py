"""
encryption.py — Hybrid Encryption: ECC (ECDH) + AES-256-EAX
=============================================================
Key Exchange  : ECDH on NIST P-256 (via cryptography library)
Data Cipher   : AES-256-EAX  (authenticated encryption)
Key Derivation: HKDF-SHA256  (derives 32-byte AES key from ECDH shared secret)

How it works
------------
Encrypt:
  1. Load/generate the master ECC key-pair (P-256).
  2. Generate a fresh ephemeral key-pair for each file.
  3. ECDH(ephemeral_private, master_public)  =>  shared_secret
  4. HKDF(shared_secret)  =>  32-byte AES key
  5. AES-256-EAX encrypt the file data.
  6. Write:  [ECC_MAGIC(5B)] [eph_pub_len(2B)] [eph_pub] [nonce(16B)] [tag(16B)] [ciphertext]

Decrypt:
  1. Read magic to detect format (ECC-hybrid or legacy AES).
  2. Read ephemeral public key from header.
  3. ECDH(master_private, ephemeral_public)  =>  shared_secret
  4. HKDF(shared_secret)  =>  32-byte AES key
  5. AES-256-EAX decrypt.

Backward-compat fallback
------------------------
Old .enc files (no ECC header) fall back to legacy AES master-key decrypt.
"""

import os
import struct

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from cryptography.hazmat.primitives.asymmetric.ec import (
    SECP256R1, generate_private_key, ECDH,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat, PrivateFormat, NoEncryption,
    load_der_private_key, load_der_public_key,
)
from cryptography.hazmat.backends import default_backend

# ─── File paths ───────────────────────────────────────────────
ECC_PRIVATE_KEY_FILE = "master_ecc.key"
LEGACY_AES_KEY_FILE  = "master.key"
ECC_MAGIC            = b"ECCV1"          # 5-byte magic for new format


# ─── ECC key management ───────────────────────────────────────

def _generate_ecc_key_pair():
    private_key = generate_private_key(SECP256R1(), default_backend())
    der = private_key.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
    with open(ECC_PRIVATE_KEY_FILE, "wb") as f:
        f.write(der)
    print("[Encryption] New ECC master key-pair generated.")
    return private_key


def _load_ecc_private_key():
    if not os.path.exists(ECC_PRIVATE_KEY_FILE):
        return _generate_ecc_key_pair()
    with open(ECC_PRIVATE_KEY_FILE, "rb") as f:
        return load_der_private_key(f.read(), password=None, backend=default_backend())


# ─── HKDF ─────────────────────────────────────────────────────

def _derive_aes_key(shared_secret: bytes) -> bytes:
    hkdf = HKDF(
        algorithm=SHA256(),
        length=32,
        salt=None,
        info=b"SecureVault-AES256-EAX",
        backend=default_backend(),
    )
    return hkdf.derive(shared_secret)


# ─── Public API ───────────────────────────────────────────────

def encrypt_file(file_path: str) -> str:
    """ECC-AES hybrid encrypt. Returns path of .enc file."""
    master_priv = _load_ecc_private_key()
    master_pub  = master_priv.public_key()

    # Ephemeral key-pair (perfect forward secrecy per file)
    eph_priv = generate_private_key(SECP256R1(), default_backend())
    eph_pub  = eph_priv.public_key()

    shared_secret = eph_priv.exchange(ECDH(), master_pub)
    aes_key = _derive_aes_key(shared_secret)

    cipher = AES.new(aes_key, AES.MODE_EAX)
    with open(file_path, "rb") as f:
        plaintext = f.read()
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)

    eph_pub_bytes = eph_pub.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    eph_pub_len   = struct.pack(">H", len(eph_pub_bytes))

    enc_path = file_path + ".enc"
    with open(enc_path, "wb") as f:
        f.write(ECC_MAGIC)
        f.write(eph_pub_len)
        f.write(eph_pub_bytes)
        f.write(cipher.nonce)   # 16 bytes
        f.write(tag)            # 16 bytes
        f.write(ciphertext)

    os.remove(file_path)
    print(f"[Encryption] ECC+AES hybrid => {enc_path}")
    return enc_path


def decrypt_file(file_path: str) -> str:
    """Auto-detect format and decrypt. Returns path of plaintext file."""
    with open(file_path, "rb") as f:
        magic = f.read(5)
    if magic == ECC_MAGIC:
        return _decrypt_ecc(file_path)
    return _decrypt_legacy_aes(file_path)


def _decrypt_ecc(file_path: str) -> str:
    master_priv = _load_ecc_private_key()
    with open(file_path, "rb") as f:
        f.read(5)  # magic
        eph_len = struct.unpack(">H", f.read(2))[0]
        eph_pub_bytes = f.read(eph_len)
        nonce      = f.read(16)
        tag        = f.read(16)
        ciphertext = f.read()

    eph_pub = load_der_public_key(eph_pub_bytes, backend=default_backend())
    shared_secret = master_priv.exchange(ECDH(), eph_pub)
    aes_key = _derive_aes_key(shared_secret)

    cipher = AES.new(aes_key, AES.MODE_EAX, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)

    out = file_path.replace(".enc", "")
    with open(out, "wb") as f:
        f.write(plaintext)
    print(f"[Encryption] ECC+AES decrypted => {out}")
    return out


def _decrypt_legacy_aes(file_path: str) -> str:
    if not os.path.exists(LEGACY_AES_KEY_FILE):
        raise FileNotFoundError(f"Legacy key '{LEGACY_AES_KEY_FILE}' not found.")
    with open(LEGACY_AES_KEY_FILE, "rb") as f:
        key = f.read()
    with open(file_path, "rb") as f:
        nonce = f.read(16); tag = f.read(16); ciphertext = f.read()
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    out = file_path.replace(".enc", "")
    with open(out, "wb") as f:
        f.write(plaintext)
    print(f"[Encryption] Legacy AES decrypted => {out}")
    return out
