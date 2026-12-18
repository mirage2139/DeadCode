import hashlib

def legacy_hash(password):
    return hashlib.md5(password.encode()).hexdigest()

def safe_hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000)
