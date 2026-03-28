#!/usr/bin/env python3
"""Password hashing with salt (bcrypt-like)."""
import hashlib,os,base64,hmac
def hash_password(password,rounds=100000):
    salt=os.urandom(16)
    dk=hashlib.pbkdf2_hmac("sha256",password.encode(),salt,rounds,32)
    return f"$pbkdf2$sha256${rounds}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"
def verify_password(password,hash_str):
    parts=hash_str.split("$")
    if len(parts)!=6: return False
    algo=parts[2];rounds=int(parts[3])
    salt=base64.b64decode(parts[4]);expected=base64.b64decode(parts[5])
    dk=hashlib.pbkdf2_hmac(algo,password.encode(),salt,rounds,32)
    return hmac.compare_digest(dk,expected)
def check_strength(password):
    score=0;feedback=[]
    if len(password)>=8: score+=1
    else: feedback.append("Too short (<8)")
    if len(password)>=12: score+=1
    if any(c.isupper() for c in password): score+=1
    else: feedback.append("No uppercase")
    if any(c.islower() for c in password): score+=1
    else: feedback.append("No lowercase")
    if any(c.isdigit() for c in password): score+=1
    else: feedback.append("No digits")
    if any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password): score+=1
    else: feedback.append("No special chars")
    strength=["very weak","weak","fair","good","strong","very strong"][min(score,5)]
    return {"score":score,"strength":strength,"feedback":feedback}
if __name__=="__main__":
    h=hash_password("MySecret123!")
    assert verify_password("MySecret123!",h)
    assert not verify_password("wrong",h)
    print(f"Hash: {h[:60]}...")
    for pw in ["abc","password","MyP@ss123","C0mpl3x!P@ssw0rd#2026"]:
        r=check_strength(pw);print(f"{pw:25s} => {r['strength']:12s} ({r['score']}/6)")
    print("Password hash OK")
