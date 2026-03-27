"""
decrypt.py — Secure File Decryption Tool
=========================================
Decrypts files previously encrypted by encrypt.py.

All tunable constants are read from .env (same directory as this script).

Usage:
    python decrypt.py <input_file.encd>

Output:
    decrypted_<original_stem>.<original_ext>
    e.g.  photo.jpg.encd → decrypted_photo.jpg

Security guarantees:
  - AES-256-GCM authentication tag is verified BEFORE any plaintext is written.
    If the password is wrong or the file has been tampered with, we abort immediately.
  - The original extension is recovered from inside the encrypted payload, so the
    output file always has the correct type.
  - No partial/decrypted data is written to disk on failure.
"""

import os
import sys
import getpass
import struct
from pathlib import Path

from dotenv import dotenv_values
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from argon2.low_level import hash_secret_raw, Type


# ── Load .env from the same directory as this script ─────────────────────────
_ENV_PATH = Path(__file__).resolve().parent / ".env"

def _load_config() -> dict:
    """
    Load and validate all required constants from .env.
    Raises a clear error if the file is missing or a key is absent.
    """
    if not _ENV_PATH.exists():
        raise FileNotFoundError(
            f".env file not found at: {_ENV_PATH}\n"
            "Make sure .env is in the same directory as decrypt.py"
        )

    cfg = dotenv_values(_ENV_PATH)

    required = [
        "ENCD_MAGIC",
        "ENCD_KDF_ID",
        "ENCD_SALT_SIZE",
        "ENCD_NONCE_SIZE",
        "ENCD_KEY_SIZE",
        "ENCD_ARGON2_TIME_COST",
        "ENCD_ARGON2_MEMORY_COST",
        "ENCD_ARGON2_PARALLELISM",
    ]
    missing = [k for k in required if k not in cfg or cfg[k] is None]
    if missing:
        raise KeyError(f"Missing keys in .env: {', '.join(missing)}")

    return cfg

_cfg = _load_config()

# ── Constants (typed, sourced entirely from .env) ─────────────────────────────
MAGIC              = _cfg["ENCD_MAGIC"].encode("ascii")    # e.g. b'ENCDv1'
KDF_ARGON2ID       = int(_cfg["ENCD_KDF_ID"])              # 0x01
SALT_SIZE          = int(_cfg["ENCD_SALT_SIZE"])           # 16
NONCE_SIZE         = int(_cfg["ENCD_NONCE_SIZE"])          # 12
KEY_SIZE           = int(_cfg["ENCD_KEY_SIZE"])            # 32
ARGON2_TIME_COST   = int(_cfg["ENCD_ARGON2_TIME_COST"])    # 3
ARGON2_MEMORY_COST = int(_cfg["ENCD_ARGON2_MEMORY_COST"])  # 65536
ARGON2_PARALLELISM = int(_cfg["ENCD_ARGON2_PARALLELISM"])  # 2


def derive_key(password: bytes, salt: bytes) -> bytes:
    """
    Re-derive the encryption key from the password and stored salt.

    The salt was randomly generated during encryption and stored in the .encd
    header, so the same key can always be reproduced given the correct password.

    Args:
        password : raw password bytes
        salt     : salt read from the .encd file

    Returns:
        KEY_SIZE-byte derived key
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


def parse_encd_header(data: bytes) -> dict:
    """
    Parse and validate the binary header of a .encd file.

    Expected layout:
        Offset  Size   Field
        ──────  ─────  ─────────────────────────────────────────────────
          0       6    Magic  (e.g. b'ENCDv1')
          6       1    KDF id (0x01 = Argon2id)
          7      16    Salt
         23      12    Nonce
         35       1    Extension length (N)
         36       N    Extension (UTF-8, no leading dot)
         36+N     *    Ciphertext (includes 16-byte GCM tag at the end)

    Args:
        data : full file contents as bytes

    Returns:
        dict with keys: kdf_id, salt, nonce, extension, ciphertext

    Raises:
        ValueError on any format / magic mismatch.
    """
    offset = 0

    # ── Magic header ─────────────────────────────────────────────────────────
    magic_len = len(MAGIC)
    if len(data) < magic_len:
        raise ValueError("File is too small to be a valid .encd file.")
    if data[offset:offset + magic_len] != MAGIC:
        raise ValueError(
            "Invalid file format: magic header not found.  "
            "Is this really a .encd file?"
        )
    offset += magic_len

    # ── Minimum size check ────────────────────────────────────────────────────
    MIN_HEADER = magic_len + 1 + SALT_SIZE + NONCE_SIZE + 1
    if len(data) < MIN_HEADER:
        raise ValueError("File is truncated; header incomplete.")

    # ── KDF identifier ────────────────────────────────────────────────────────
    kdf_id = data[offset]
    if kdf_id != KDF_ARGON2ID:
        raise ValueError(f"Unsupported KDF identifier: 0x{kdf_id:02X}")
    offset += 1

    # ── Salt ──────────────────────────────────────────────────────────────────
    salt = data[offset:offset + SALT_SIZE]
    offset += SALT_SIZE

    # ── Nonce ─────────────────────────────────────────────────────────────────
    nonce = data[offset:offset + NONCE_SIZE]
    offset += NONCE_SIZE

    # ── Extension length + extension ──────────────────────────────────────────
    ext_len = struct.unpack("B", data[offset:offset + 1])[0]
    offset += 1

    if len(data) < offset + ext_len:
        raise ValueError("File is truncated; extension field incomplete.")

    extension = data[offset:offset + ext_len].decode("utf-8")
    offset += ext_len

    # ── Ciphertext ────────────────────────────────────────────────────────────
    # Everything after the header is ciphertext + the 16-byte GCM authentication tag.
    ciphertext = data[offset:]

    # AES-GCM tag alone is 16 bytes; a valid file needs at least that.
    if len(ciphertext) < 16:
        raise ValueError("File is too small; ciphertext is missing or truncated.")

    return {
        "kdf_id"    : kdf_id,
        "salt"      : salt,
        "nonce"     : nonce,
        "extension" : extension,
        "ciphertext": ciphertext,
    }


def build_output_path(input_path: str, extension: str) -> str:
    """
    Construct the output filename for the decrypted file.

    e.g.  /tmp/photo.jpg.encd  →  /tmp/decrypted_photo.jpg
    """
    directory    = os.path.dirname(os.path.abspath(input_path))
    basename     = os.path.basename(input_path)

    # Strip the outer .encd extension to get the original filename
    original_name = basename[:-5] if basename.lower().endswith(".encd") else basename
    stem, _       = os.path.splitext(original_name)
    out_name      = f"decrypted_{stem}.{extension}" if extension else f"decrypted_{stem}"

    return os.path.join(directory, out_name)


def decrypt_file(input_path: str, password: str) -> str:
    """
    Parse a .encd file, derive the key, authenticate and decrypt the payload.

    The AES-GCM authentication tag is verified by the AESGCM.decrypt() call.
    If the tag does not match (wrong password, corrupted file, tampered data),
    cryptography raises InvalidTag and we abort without writing any output.

    Args:
        input_path : path to the .encd file
        password   : user-supplied password

    Returns:
        Path to the decrypted output file.
    """
    # ── 1. Read the encrypted file ────────────────────────────────────────────
    if not os.path.isfile(input_path):
        raise FileNotFoundError(f"Input file not found: {input_path}")

    file_size = os.path.getsize(input_path)
    print(f"[*] Input file   : {input_path}  ({file_size:,} bytes)")

    with open(input_path, "rb") as fh:
        raw = fh.read()

    # ── 2. Parse and validate the header ──────────────────────────────────────
    header = parse_encd_header(raw)

    # ── 3. Derive the key ─────────────────────────────────────────────────────
    print("[*] Deriving key with Argon2id …  (this may take a moment)")
    key = derive_key(password.encode("utf-8"), header["salt"])

    # ── 4. Decrypt and authenticate with AES-256-GCM ─────────────────────────
    # AESGCM.decrypt() raises InvalidTag if the authentication tag does not
    # match — meaning either the password is wrong or the file was tampered with.
    # We deliberately use a single generic error message to avoid leaking
    # information about which condition triggered the failure.
    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(header["nonce"], header["ciphertext"], None)
    except InvalidTag:
        # Do NOT write any output.  Do NOT reveal whether the password or the
        # file itself is the problem.
        raise ValueError(
            "Decryption failed: incorrect password or file has been tampered with."
        )
    finally:
        # Best-effort key erasure from local scope
        key = b"\x00" * KEY_SIZE

    # ── 5. Write the plaintext output ─────────────────────────────────────────
    output_path = build_output_path(input_path, header["extension"])

    with open(output_path, "wb") as fh:
        fh.write(plaintext)

    del plaintext   # release reference

    out_size = os.path.getsize(output_path)
    print(f"[+] Decrypted to : {output_path}  ({out_size:,} bytes)")
    return output_path


def main() -> None:
    if len(sys.argv) != 2:
        print("Usage: python decrypt.py <input_file.encd>")
        sys.exit(1)

    input_path = sys.argv[1]

    if not input_path.lower().endswith(".encd"):
        print("[!] Warning: file does not have a .encd extension.  Proceeding anyway.")

    # getpass() reads the password without echoing it to the terminal
    password = getpass.getpass("Enter decryption password: ")
    if not password:
        print("[!] Password must not be empty.")
        sys.exit(1)

    try:
        decrypt_file(input_path, password)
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
        password = ""


if __name__ == "__main__":
    main()