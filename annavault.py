#!/usr/bin/env python3
"""
annavault.py — Long-term archival encryption

Python: 3.12.x
Encryption: AES-256-GCM
KDF: Argon2id (low-level, spec-aligned)
"""

# import os
import sys
import base64
import argparse
import getpass
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from argon2.low_level import hash_secret_raw, Type


# =========================
# Cryptographic parameters
# =========================

ARGON_TIME = 3
ARGON_MEMORY = 256 * 1024  # KB = 256 MB
ARGON_PARALLELISM = 4

KEY_LEN = 32          # 256-bit keys
NONCE_LEN = 12        # AES-GCM standard
SALT_LEN = 16


# =========================
# Utility helpers
# =========================

def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def derive_key(password: str, salt: bytes) -> bytes:
    """
    Derive a key-encryption-key using Argon2id.
    This directly matches the Argon2 specification.
    """
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=ARGON_TIME,
        memory_cost=ARGON_MEMORY,
        parallelism=ARGON_PARALLELISM,
        hash_len=KEY_LEN,
        type=Type.ID,
    )


def prompt_password(confirm: bool = False) -> str:
    pw = getpass.getpass("Password: ")
    if confirm:
        if pw != getpass.getpass("Confirm password: "):
            sys.exit("ERROR: Passwords do not match.")
    if len(pw) < 12:
        print("WARNING: Use a long passphrase if possible.")
    return pw

def info(input_file: str):
    raw = open(input_file, "rb").read()

    if b"----- DATA -----\n" not in raw:
        sys.exit("ERROR: Not a valid Anna Vault file.")

    header = raw.split(b"----- DATA -----\n", 1)[0]
    lines = header.decode(errors="replace").splitlines()

    print("Anna Vault File Information")
    print("---------------------------")

    for line in lines:
        if line.startswith(("Version:", "KDF:", "KDF-Time:", "KDF-Memory:", "KDF-Parallelism:", "Purpose:")):
            print(line)


# =========================
# Encryption
# =========================

def encrypt(input_file: str, output_file: str):
    plaintext = open(input_file, "rb").read()

    print("Enter OWNER password")
    owner_pw = prompt_password(confirm=True)

    print("\nEnter NOTARY password")
    notary_pw = prompt_password(confirm=True)

    # Generate random data key
    data_key = secrets.token_bytes(KEY_LEN)

    wrapped_keys = []

    for purpose, password in [("Owner", owner_pw), ("Notary", notary_pw)]:
        salt = secrets.token_bytes(SALT_LEN)
        nonce = secrets.token_bytes(NONCE_LEN)
        kek = derive_key(password, salt)
        aes = AESGCM(kek)
        encrypted_key = aes.encrypt(nonce, data_key, None)

        wrapped_keys.append((purpose, salt, nonce, encrypted_key))

    data_nonce = secrets.token_bytes(NONCE_LEN)
    ciphertext = AESGCM(data_key).encrypt(data_nonce, plaintext, None)

    with open(output_file, "wb") as f:
        f.write(b"----- ANNA VAULT FILE -----\n")
        f.write(b"Version: 1\n\n")

        f.write(b"KDF: Argon2id\n")
        f.write(f"KDF-Time: {ARGON_TIME}\n".encode())
        f.write(f"KDF-Memory: {ARGON_MEMORY}\n".encode())
        f.write(f"KDF-Parallelism: {ARGON_PARALLELISM}\n\n".encode())

        for purpose, salt, nonce, enc_key in wrapped_keys:
            f.write(b"Wrapped-Key:\n")
            f.write(f"Purpose: {purpose}\n".encode())
            f.write(f"Salt: {b64e(salt)}\n".encode())
            f.write(f"Nonce: {b64e(nonce)}\n".encode())
            f.write(f"Encrypted-Key: {b64e(enc_key)}\n\n".encode())

        f.write(f"Data-Nonce: {b64e(data_nonce)}\n".encode())
        f.write(b"----- DATA -----\n")
        f.write(ciphertext)

    print("Encryption complete.")


# =========================
# Decryption
# =========================

def decrypt(input_file: str, output_file: str):
    raw = open(input_file, "rb").read()
    header, ciphertext = raw.split(b"----- DATA -----\n", 1)

    lines = header.decode().splitlines()
    wrapped_keys = []
    data_nonce = None

    i = 0
    while i < len(lines):
        if lines[i] == "Wrapped-Key:":
            purpose = lines[i + 1].split(": ", 1)[1]
            salt = b64d(lines[i + 2].split(": ", 1)[1])
            nonce = b64d(lines[i + 3].split(": ", 1)[1])
            enc_key = b64d(lines[i + 4].split(": ", 1)[1])
            wrapped_keys.append((purpose, salt, nonce, enc_key))
            i += 5
        elif lines[i].startswith("Data-Nonce:"):
            data_nonce = b64d(lines[i].split(": ", 1)[1])
        i += 1

    password = getpass.getpass("Password: ")

    data_key = None
    for _, salt, nonce, enc_key in wrapped_keys:
        try:
            kek = derive_key(password, salt)
            data_key = AESGCM(kek).decrypt(nonce, enc_key, None)
            break
        except Exception:
            pass

    if data_key is None:
        sys.exit("ERROR: Password did not unlock any stored key. It is likely incorrect.")

    plaintext = AESGCM(data_key).decrypt(data_nonce, ciphertext, None)
    open(output_file, "wb").write(plaintext)

    print("Decryption complete.")


# =========================
# CLI
# =========================

def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("encrypt")
    e.add_argument("input")
    e.add_argument("output")

    d = sub.add_parser("decrypt")
    d.add_argument("input")
    d.add_argument("output")

    i = sub.add_parser("info")
    i.add_argument("input")


    args = p.parse_args()

    if args.cmd == "encrypt":
        encrypt(args.input, args.output)
    elif args.cmd == "decrypt":
        decrypt(args.input, args.output)
    elif args.cmd == "info":
        info(args.input)


if __name__ == "__main__":
    main()
