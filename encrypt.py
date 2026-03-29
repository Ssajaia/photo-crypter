import os
import sys
import getpass
import struct
from pathlib import Path

from dotenv import dotenv_values
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from argon2.low_level import hash_secret_raw, Type


_ENV_PATH = Path(__file__).resolve().parent / ".env"


def _load_config() -> dict:
    if not _ENV_PATH.exists():
        raise FileNotFoundError(
            f".env file not found at: {_ENV_PATH}\n"
            "Make sure .env is in the same directory as encrypt.py"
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
        "ENCD_OUTPUT_EXTENSION",
        "ENCD_DECRYPTED_PREFIX",
        "ENCD_MAX_EXT_BYTES",
        "ENCD_GCM_TAG_SIZE",
    ]
    missing = [k for k in required if k not in cfg or cfg[k] is None]
    if missing:
        raise KeyError(f"Missing keys in .env: {', '.join(missing)}")
    return cfg


_cfg = _load_config()

MAGIC              = _cfg["ENCD_MAGIC"].encode("ascii")
KDF_ARGON2ID       = int(_cfg["ENCD_KDF_ID"])
SALT_SIZE          = int(_cfg["ENCD_SALT_SIZE"])
NONCE_SIZE         = int(_cfg["ENCD_NONCE_SIZE"])
KEY_SIZE           = int(_cfg["ENCD_KEY_SIZE"])
ARGON2_TIME_COST   = int(_cfg["ENCD_ARGON2_TIME_COST"])
ARGON2_MEMORY_COST = int(_cfg["ENCD_ARGON2_MEMORY_COST"])
ARGON2_PARALLELISM = int(_cfg["ENCD_ARGON2_PARALLELISM"])
OUTPUT_EXTENSION   = _cfg["ENCD_OUTPUT_EXTENSION"]
MAX_EXT_BYTES      = int(_cfg["ENCD_MAX_EXT_BYTES"])


def derive_key(password: bytes, salt: bytes) -> bytes:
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
    if not os.path.isfile(input_path):
        raise FileNotFoundError(f"Input file not found: {input_path}")

    file_size = os.path.getsize(input_path)
    if file_size == 0:
        raise ValueError("Input file is empty.")

    print(f"[*] Input file   : {input_path}  ({file_size:,} bytes)")

    _, ext_with_dot = os.path.splitext(input_path)
    original_ext    = ext_with_dot.lstrip(".")
    ext_bytes       = original_ext.encode("utf-8")

    if len(ext_bytes) > MAX_EXT_BYTES:
        raise ValueError(f"File extension exceeds maximum length of {MAX_EXT_BYTES} bytes.")

    salt  = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    print("[*] Deriving key with Argon2id …  (this may take a moment)")
    key = derive_key(password.encode("utf-8"), salt)

    with open(input_path, "rb") as fh:
        plaintext = fh.read()

    aesgcm     = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    del plaintext
    key = b"\x00" * KEY_SIZE

    output_path = input_path + f".{OUTPUT_EXTENSION}"

    with open(output_path, "wb") as fh:
        fh.write(MAGIC)
        fh.write(bytes([KDF_ARGON2ID]))
        fh.write(salt)
        fh.write(nonce)
        fh.write(struct.pack("B", len(ext_bytes)))
        fh.write(ext_bytes)
        fh.write(ciphertext)

    out_size = os.path.getsize(output_path)
    print(f"[+] Encrypted to : {output_path}  ({out_size:,} bytes)")
    return output_path


def main() -> None:
    if len(sys.argv) != 2:
        print("Usage: python encrypt.py <input_file>")
        sys.exit(1)

    input_path = sys.argv[1]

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
        password = ""
        confirm  = ""


if __name__ == "__main__":
    main()