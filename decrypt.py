import os
import sys
import getpass
import struct
from pathlib import Path

from dotenv import dotenv_values
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from argon2.low_level import hash_secret_raw, Type


_ENV_PATH = Path(__file__).resolve().parent / ".env"


def _load_config() -> dict:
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
DECRYPTED_PREFIX   = _cfg["ENCD_DECRYPTED_PREFIX"]
GCM_TAG_SIZE       = int(_cfg["ENCD_GCM_TAG_SIZE"])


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


def parse_encd_header(data: bytes) -> dict:
    offset    = 0
    magic_len = len(MAGIC)

    if len(data) < magic_len:
        raise ValueError("File is too small to be a valid .encd file.")
    if data[offset:offset + magic_len] != MAGIC:
        raise ValueError("Invalid file format: magic header not found.")
    offset += magic_len

    min_header = magic_len + 1 + SALT_SIZE + NONCE_SIZE + 1
    if len(data) < min_header:
        raise ValueError("File is truncated; header incomplete.")

    kdf_id = data[offset]
    if kdf_id != KDF_ARGON2ID:
        raise ValueError(f"Unsupported KDF identifier: 0x{kdf_id:02X}")
    offset += 1

    salt = data[offset:offset + SALT_SIZE]
    offset += SALT_SIZE

    nonce = data[offset:offset + NONCE_SIZE]
    offset += NONCE_SIZE

    ext_len = struct.unpack("B", data[offset:offset + 1])[0]
    offset += 1

    if len(data) < offset + ext_len:
        raise ValueError("File is truncated; extension field incomplete.")

    extension = data[offset:offset + ext_len].decode("utf-8")
    offset += ext_len

    ciphertext = data[offset:]

    if len(ciphertext) < GCM_TAG_SIZE:
        raise ValueError("File is too small; ciphertext is missing or truncated.")

    return {
        "kdf_id"    : kdf_id,
        "salt"      : salt,
        "nonce"     : nonce,
        "extension" : extension,
        "ciphertext": ciphertext,
    }


def build_output_path(input_path: str, extension: str) -> str:
    directory     = os.path.dirname(os.path.abspath(input_path))
    basename      = os.path.basename(input_path)
    original_name = basename[:-(len(OUTPUT_EXTENSION) + 1)] if basename.lower().endswith(f".{OUTPUT_EXTENSION}") else basename
    stem, _       = os.path.splitext(original_name)
    out_name      = f"{DECRYPTED_PREFIX}{stem}.{extension}" if extension else f"{DECRYPTED_PREFIX}{stem}"
    return os.path.join(directory, out_name)


def decrypt_file(input_path: str, password: str) -> str:
    if not os.path.isfile(input_path):
        raise FileNotFoundError(f"Input file not found: {input_path}")

    file_size = os.path.getsize(input_path)
    print(f"[*] Input file   : {input_path}  ({file_size:,} bytes)")

    with open(input_path, "rb") as fh:
        raw = fh.read()

    header = parse_encd_header(raw)

    print("[*] Deriving key with Argon2id …  (this may take a moment)")
    key = derive_key(password.encode("utf-8"), header["salt"])

    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(header["nonce"], header["ciphertext"], None)
    except InvalidTag:
        raise ValueError("Decryption failed: incorrect password or file has been tampered with.")
    finally:
        key = b"\x00" * KEY_SIZE

    output_path = build_output_path(input_path, header["extension"])

    with open(output_path, "wb") as fh:
        fh.write(plaintext)

    del plaintext

    out_size = os.path.getsize(output_path)
    print(f"[+] Decrypted to : {output_path}  ({out_size:,} bytes)")
    return output_path


def main() -> None:
    if len(sys.argv) != 2:
        print("Usage: python decrypt.py <input_file.encd>")
        sys.exit(1)

    input_path = sys.argv[1]

    if not input_path.lower().endswith(f".{OUTPUT_EXTENSION}"):
        print(f"[!] Warning: file does not have a .{OUTPUT_EXTENSION} extension. Proceeding anyway.")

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