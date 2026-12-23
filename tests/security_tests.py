import os
import sys

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from src.algorithms import (
    hash_argon2id, verify_argon2id,
    hash_scrypt, verify_scrypt,
    hash_pbkdf2, verify_pbkdf2,
    hash_unsalted_sha256, verify_unsalted_sha256,
)


def main():
    password = "CorrectHorseBatteryStaple!2026"
    wrong_password = "WrongPassword!2026"

    schemes = [
        ("Argon2id", hash_argon2id, verify_argon2id),
        ("Scrypt", hash_scrypt, verify_scrypt),
        ("PBKDF2-SHA256", hash_pbkdf2, verify_pbkdf2),
        ("Unsalted SHA-256", hash_unsalted_sha256, verify_unsalted_sha256),
    ]

    print("=== SECURITY & FUNCTIONAL TEST RESULTS ===\n")
    for name, hash_fn, verify_fn in schemes:
        h1 = hash_fn(password)
        h2 = hash_fn(password)

        normal_ok = verify_fn(password, h1)
        wrong_rejected = not verify_fn(wrong_password, h1)

        last_char = "0" if h1[-1] != "0" else "1"
        tampered_hash = h1[:-1] + last_char
        tamper_detected = not verify_fn(password, tampered_hash)

        salt_unique = h1 != h2

        print(f"[{name}]")
        print(f"  1. Normal Verification   : {'PASS' if normal_ok else 'FAIL'}")
        print(f"  2. Wrong Password Reject : {'PASS' if wrong_rejected else 'FAIL'}")
        print(f"  3. Tamper Detection      : {'PASS' if tamper_detected else 'FAIL'}")
        print(f"  4. Salt Uniqueness       : {'PASS' if salt_unique else 'FAIL (Deterministic / Vulnerable)'}\n")


if __name__ == "__main__":
    main()