"""
encrypt.py — Secure File Encryption Tool
=========================================
Encrypts any file into a custom .encd format using:
  - Argon2id  : password-based key derivation (memory-hard, modern)
  - AES-256-GCM : authenticated encryption (confidentiality + integrity)

Usage:
    python encrypt.py <input_file>

Output:
    <input_file>.encd   (e.g. photo.jpg → photo.jpg.encd)

Binary layout of .encd file:
    [6 bytes]  Magic header  : b'ENCDv1'
    [1 byte ]  KDF id        : 0x01 = Argon2id
    [16 bytes] Salt          : random, used for key derivation
    [12 bytes] Nonce         : random IV for AES-256-GCM
    [1 byte ]  Ext length    : byte-length of original extension string
    [N bytes]  Extension     : original file extension (e.g. "jpg"), UTF-8, no dot
    [M bytes]  Ciphertext    : AES-256-GCM ciphertext  (plaintext bytes + 16-byte GCM tag appended automatically)
"""

import os
import sys
import getpass
import struct

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from argon2.low_level import hash_secret_raw, Type

# ── Format constants ──────────────────────────────────────────────────────────
MAGIC           = b"ENCDv1"          # 6-byte magic header for format identification
KDF_ARGON2ID    = 0x01               # KDF identifier stored in the file header
SALT_SIZE       = 16                 # bytes  (NIST SP 800-132 minimum)
NONCE_SIZE      = 12                 # bytes  (96-bit nonce recommended for AES-GCM)
KEY_SIZE        = 32                 # bytes  (256-bit key for AES-256)

# ── Argon2id parameters ───────────────────────────────────────────────────────
# These are deliberately tuned to be expensive for an attacker while remaining
# tolerable for interactive use (~0.5-1 s on modern hardware).
ARGON2_TIME_COST   = 3               # iterations
ARGON2_MEMORY_COST = 65536           # KiB  (64 MiB)
ARGON2_PARALLELISM = 2               # lanes / threads


def derive_key(password: bytes, salt: bytes) -> bytes:
    """
    Derive a 256-bit key from a password using Argon2id.

    Argon2id is the winner of the Password Hashing Competition (2015) and is
    the current best-practice KDF.  The 'id' variant combines the side-channel
    resistance of Argon2i with the GPU-hardness of Argon2d.

    Args:
        password : raw password bytes
        salt     : 16-byte random salt (must be unique per encryption)

    Returns:
        32-byte derived key
    """
    return hash_secret_raw(
        secret      = password,
        salt        = salt,
        time_cost   = ARGON2_TIME_COST,
        memory_cost = ARGON2_MEMORY_COST,
        parallelism = ARGON2_PARALLELISM,
        hash_len    = KEY_SIZE,
        type        = Type.ID,
    )


def encrypt_file(input_path: str, password: str) -> str:
    """
    Read, encrypt, and write a .encd file.

    Steps:
      1. Read the source file as raw bytes.
      2. Generate a cryptographically random salt and nonce.
      3. Derive a 256-bit AES key via Argon2id.
      4. Encrypt + authenticate using AES-256-GCM.
         GCM produces ciphertext || 16-byte authentication tag in one call.
      5. Assemble and write the structured .encd file.

    Args:
        input_path : path to the file to encrypt
        password   : user-supplied password (plain text)

    Returns:
        Path to the output .encd file.
    """
    # ── 1. Validate input ─────────────────────────────────────────────────────
    if not os.path.isfile(input_path):
        raise FileNotFoundError(f"Input file not found: {input_path}")

    file_size = os.path.getsize(input_path)
    if file_size == 0:
        raise ValueError("Input file is empty.")

    print(f"[*] Input file   : {input_path}  ({file_size:,} bytes)")

    # ── 2. Extract the original extension ────────────────────────────────────
    # We store it so decryption can restore the correct filename.
    _, ext_with_dot = os.path.splitext(input_path)
    original_ext    = ext_with_dot.lstrip(".")          # e.g. "jpg", "png", "pdf"
    ext_bytes       = original_ext.encode("utf-8")

    if len(ext_bytes) > 255:
        raise ValueError("File extension is unreasonably long (> 255 bytes).")

    # ── 3. Generate random salt and nonce ────────────────────────────────────
    # os.urandom() uses the OS CSPRNG (/dev/urandom on Linux, CryptGenRandom on Windows)
    salt  = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    # ── 4. Derive encryption key ──────────────────────────────────────────────
    print("[*] Deriving key with Argon2id …  (this may take a moment)")
    key = derive_key(password.encode("utf-8"), salt)

    # ── 5. Read plaintext ────────────────────────────────────────────────────
    with open(input_path, "rb") as fh:
        plaintext = fh.read()

    # ── 6. Encrypt with AES-256-GCM ──────────────────────────────────────────
    # AESGCM.encrypt() returns ciphertext + 16-byte authentication tag concatenated.
    # No additional authenticated data (AAD) is needed here; the magic header
    # provides format versioning separately.
    aesgcm     = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    # Zero out key and plaintext from memory as soon as possible.
    # (Python cannot guarantee memory zeroing, but we do our best.)
    del plaintext
    key = b"\x00" * KEY_SIZE   # overwrite reference

    # ── 7. Assemble .encd file ────────────────────────────────────────────────
    output_path = input_path + ".encd"

    with open(output_path, "wb") as fh:
        fh.write(MAGIC)                              # [6]  magic
        fh.write(bytes([KDF_ARGON2ID]))              # [1]  KDF id
        fh.write(salt)                               # [16] salt
        fh.write(nonce)                              # [12] nonce
        fh.write(struct.pack("B", len(ext_bytes)))   # [1]  ext length
        fh.write(ext_bytes)                          # [N]  extension
        fh.write(ciphertext)                         # [M]  ciphertext + GCM tag

    out_size = os.path.getsize(output_path)
    print(f"[+] Encrypted to : {output_path}  ({out_size:,} bytes)")
    return output_path


def main() -> None:
    if len(sys.argv) != 2:
        print("Usage: python encrypt.py <input_file>")
        sys.exit(1)

    input_path = sys.argv[1]

    # getpass() reads the password without echoing it to the terminal
    password = getpass.getpass("Enter encryption password: ")
    if not password:
        print("[!] Password must not be empty.")
        sys.exit(1)

    confirm = getpass.getpass("Confirm password        : ")
    if password != confirm:
        print("[!] Passwords do not match.")
        sys.exit(1)

    try:
        encrypt_file(input_path, password)
        print("[+] Done.")
    except FileNotFoundError as exc:
        print(f"[!] {exc}")
        sys.exit(1)
    except ValueError as exc:
        print(f"[!] {exc}")
        sys.exit(1)
    except Exception as exc:
        print(f"[!] Unexpected error: {exc}")
        sys.exit(1)
    finally:
        # Overwrite the local password variable
        password = ""
        confirm  = ""


if __name__ == "__main__":
    main()