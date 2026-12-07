"""Encryption engine for CYBERNEX.
AES-256-GCM (secure, modern) and DES-CBC (educational/obsolete comparison only).

File format (binary):
  MAGIC(6) | VERSION(1) | ALGO(1) | SALT(16) | NONCE/IV(12 or 8) | TAG(16, AES only) | CIPHERTEXT
Password-based keys derived with PBKDF2-HMAC-SHA256.
"""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from typing import Tuple

from Crypto.Cipher import AES, DES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad


MAGIC = b"CYBNEX"
VERSION = 1
ALGO_AES256_GCM = 1
ALGO_DES_CBC = 2  # educational only

PBKDF2_ITERATIONS = 200_000
SALT_LEN = 16
AES_NONCE_LEN = 12
AES_TAG_LEN = 16
AES_KEY_LEN = 32
DES_KEY_LEN = 8
DES_IV_LEN = 8
DES_BLOCK = 8


class CryptoError(Exception):
    pass


def _derive_key(password: str, salt: bytes, length: int) -> bytes:
    if not password:
        raise CryptoError("Password/key is required.")
    return PBKDF2(password.encode("utf-8"), salt, dkLen=length, count=PBKDF2_ITERATIONS, hmac_hash_module=SHA256)


def _normalize_des_key(key: bytes) -> bytes:
    # DES expects 8 bytes; adjust parity bits to avoid weak-key rejections on some systems.
    out = bytearray()
    for b in key[:8].ljust(8, b"\0"):
        b &= 0xFE
        # set parity bit so total bits set is odd
        if bin(b).count("1") % 2 == 0:
            b |= 1
        out.append(b)
    return bytes(out)


# ---------- AES-256-GCM ----------

def encrypt_bytes_aes(plaintext: bytes, password: str) -> bytes:
    salt = get_random_bytes(SALT_LEN)
    key = _derive_key(password, salt, AES_KEY_LEN)
    nonce = get_random_bytes(AES_NONCE_LEN)  # never reuse with same key (fresh salt => fresh key)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    header = MAGIC + struct.pack("BB", VERSION, ALGO_AES256_GCM) + salt + nonce + tag
    return header + ciphertext


def decrypt_bytes_aes(data: bytes, password: str) -> bytes:
    min_len = len(MAGIC) + 2 + SALT_LEN + AES_NONCE_LEN + AES_TAG_LEN
    if len(data) < min_len:
        raise CryptoError("Encrypted data is too short or corrupted.")
    off = 0
    if data[off:off+len(MAGIC)] != MAGIC:
        raise CryptoError("Not a CYBERNEX AES encrypted file.")
    off += len(MAGIC)
    ver, algo = struct.unpack("BB", data[off:off+2]); off += 2
    if ver != VERSION or algo != ALGO_AES256_GCM:
        raise CryptoError("Unsupported encryption format/version.")
    salt = data[off:off+SALT_LEN]; off += SALT_LEN
    nonce = data[off:off+AES_NONCE_LEN]; off += AES_NONCE_LEN
    tag = data[off:off+AES_TAG_LEN]; off += AES_TAG_LEN
    ciphertext = data[off:]
    key = _derive_key(password, salt, AES_KEY_LEN)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    try:
        return cipher.decrypt_and_verify(ciphertext, tag)
    except (ValueError, KeyError) as e:
        # ValueError covers wrong password/tag/corruption
        raise CryptoError("Decryption failed: wrong password or file was modified.") from e


# ---------- DES-CBC (educational only) ----------

def encrypt_bytes_des(plaintext: bytes, password: str) -> bytes:
    salt = get_random_bytes(SALT_LEN)
    key = _normalize_des_key(_derive_key(password, salt, DES_KEY_LEN))
    iv = get_random_bytes(DES_IV_LEN)
    cipher = DES.new(key, DES.MODE_CBC, iv=iv)
    ciphertext = cipher.encrypt(pad(plaintext, DES_BLOCK, style="pkcs7"))
    header = MAGIC + struct.pack("BB", VERSION, ALGO_DES_CBC) + salt + iv
    return header + ciphertext


def decrypt_bytes_des(data: bytes, password: str) -> bytes:
    min_len = len(MAGIC) + 2 + SALT_LEN + DES_IV_LEN + DES_BLOCK
    if len(data) < min_len:
        raise CryptoError("Encrypted data is too short or corrupted.")
    off = 0
    if data[off:off+len(MAGIC)] != MAGIC:
        raise CryptoError("Not a CYBERNEX DES encrypted file.")
    off += len(MAGIC)
    ver, algo = struct.unpack("BB", data[off:off+2]); off += 2
    if ver != VERSION or algo != ALGO_DES_CBC:
        raise CryptoError("Unsupported encryption format/version.")
    salt = data[off:off+SALT_LEN]; off += SALT_LEN
    iv = data[off:off+DES_IV_LEN]; off += DES_IV_LEN
    ciphertext = data[off:]
    key = _normalize_des_key(_derive_key(password, salt, DES_KEY_LEN))
    cipher = DES.new(key, DES.MODE_CBC, iv=iv)
    try:
        return unpad(cipher.decrypt(ciphertext), DES_BLOCK, style="pkcs7")
    except (ValueError, KeyError) as e:
        raise CryptoError("Decryption failed: wrong password or file was modified/corrupted.") from e


# ---------- File helpers ----------

def encrypt_file(input_path: str, output_path: str, password: str, algorithm: str) -> dict:
    algo = algorithm.upper().strip()
    data = _read_file(input_path)
    if algo == "AES":
        out = encrypt_bytes_aes(data, password)
    elif algo == "DES":
        out = encrypt_bytes_des(data, password)
    else:
        raise CryptoError("Algorithm must be AES or DES.")
    _write_file(output_path, out)
    return {"algorithm": algo, "input_size": len(data), "output_size": len(out), "output_path": output_path}


def decrypt_file(input_path: str, output_path: str, password: str, algorithm: str) -> dict:
    algo = algorithm.upper().strip()
    data = _read_file(input_path)
    if algo == "AES":
        out = decrypt_bytes_aes(data, password)
    elif algo == "DES":
        out = decrypt_bytes_des(data, password)
    else:
        raise CryptoError("Algorithm must be AES or DES.")
    _write_file(output_path, out)
    return {"algorithm": algo, "input_size": len(data), "output_size": len(out), "output_path": output_path}


def _read_file(path: str) -> bytes:
    p = os.path.abspath(path)
    if not os.path.isfile(p):
        raise CryptoError(f"Input file not found: {path}")
    with open(p, "rb") as f:
        return f.read()


def _write_file(path: str, data: bytes) -> None:
    p = os.path.abspath(path)
    os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
    # Never overwrite silently if same as input is handled by caller; here we write atomically-ish.
    with open(p, "wb") as f:
        f.write(data)
