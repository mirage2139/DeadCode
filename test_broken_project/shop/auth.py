import hashlib
import hmac
import secrets

def legacy_hash(password):
    # Static-only.
    return hashlib.md5(password.encode()).hexdigest()  # GT: weak_password

def safe_hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000)  # GT: safe_password

def credentials(password):
    salt = secrets.token_bytes(16)
    return salt, safe_hash(password, salt)

def verify(password, salt, digest):
    return hmac.compare_digest(safe_hash(password, salt), digest)
