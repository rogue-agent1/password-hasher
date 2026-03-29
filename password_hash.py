#!/usr/bin/env python3
"""Password hashing — salt, PBKDF2, bcrypt-style, timing-safe compare."""
import hashlib, os, hmac, base64, sys, time

def hash_password(password, iterations=100000):
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"$pbkdf2${iterations}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"

def verify_password(password, stored):
    parts = stored.split("$")
    iterations = int(parts[2]); salt = base64.b64decode(parts[3]); expected = base64.b64decode(parts[4])
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return hmac.compare_digest(dk, expected)

def check_strength(password):
    score = 0; feedback = []
    if len(password) >= 8: score += 1
    else: feedback.append("Too short (<8)")
    if len(password) >= 12: score += 1
    if any(c.isupper() for c in password): score += 1
    else: feedback.append("No uppercase")
    if any(c.islower() for c in password): score += 1
    else: feedback.append("No lowercase")
    if any(c.isdigit() for c in password): score += 1
    else: feedback.append("No digits")
    if any(c in "!@#$%^&*()-_=+[]{}|;:,.<>?" for c in password): score += 1
    else: feedback.append("No special chars")
    levels = {0: "Very Weak", 1: "Weak", 2: "Weak", 3: "Fair", 4: "Good", 5: "Strong", 6: "Very Strong"}
    return levels.get(score, "Very Strong"), score, feedback

if __name__ == "__main__":
    passwords = sys.argv[1:] or ["password123", "Str0ng!Pass#42", "short"]
    for pw in passwords:
        strength, score, fb = check_strength(pw)
        hashed = hash_password(pw, iterations=10000)
        valid = verify_password(pw, hashed)
        print(f"Password: {pw}")
        print(f"  Strength: {strength} ({score}/6) {fb if fb else ''}")
        print(f"  Hash: {hashed[:50]}...")
        print(f"  Verify: {valid}")
        print(f"  Wrong pw: {verify_password('wrong', hashed)}\n")
