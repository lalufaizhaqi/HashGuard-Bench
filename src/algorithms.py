import base64
import hashlib
import hmac
import os
from argon2 import PasswordHasher


def hash_argon2id(password, time_cost=2, memory_cost=65536, parallelism=2):
    ph = PasswordHasher(time_cost=time_cost, memory_cost=memory_cost, parallelism=parallelism)
    return ph.hash(password)


def verify_argon2id(a, b):
    try:
        ph = PasswordHasher()
        if str(a).startswith("$argon2"):
            return ph.verify(a, b)
        return ph.verify(b, a)
    except Exception:
        return False


def hash_scrypt(password, n=16384, r=8, p=1):
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32, maxmem=1024 * 1024 * 256)
    s_b64 = base64.b64encode(salt).decode("ascii")
    d_b64 = base64.b64encode(dk).decode("ascii")
    return f"scrypt:{n}:{r}:{p}:{s_b64}:{d_b64}"


def verify_scrypt(a, b):
    try:
        stored_hash, password = (a, b) if str(a).startswith("scrypt:") else (b, a)
        parts = stored_hash.split(":")
        if len(parts) != 6 or parts[0] != "scrypt":
            return False
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt = base64.b64decode(parts[4])
        expected = base64.b64decode(parts[5])
        dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32, maxmem=1024 * 1024 * 256)
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


def hash_pbkdf2(password, iterations=100000):
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=32)
    s_b64 = base64.b64encode(salt).decode("ascii")
    d_b64 = base64.b64encode(dk).decode("ascii")
    return f"pbkdf2:{iterations}:{s_b64}:{d_b64}"


def verify_pbkdf2(a, b):
    try:
        stored_hash, password = (a, b) if str(a).startswith("pbkdf2:") else (b, a)
        parts = stored_hash.split(":")
        if len(parts) != 4 or parts[0] != "pbkdf2":
            return False
        iterations = int(parts[1])
        salt = base64.b64decode(parts[2])
        expected = base64.b64decode(parts[3])
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=32)
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


def hash_unsalted_sha256(password):
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def verify_unsalted_sha256(a, b):
    try:
        hash_a = hashlib.sha256(str(a).encode("utf-8")).hexdigest()
        hash_b = hashlib.sha256(str(b).encode("utf-8")).hexdigest()
        return hmac.compare_digest(hash_a, str(b)) or hmac.compare_digest(hash_b, str(a))
    except Exception:
        return False