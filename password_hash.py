#!/usr/bin/env python3
"""password_hash - Password hashing with configurable rounds and verification."""
import hashlib, os, sys, base64, struct, time

def generate_salt(length=16):
    return os.urandom(length)

def hash_password(password, salt=None, rounds=100000, algorithm="sha256"):
    if salt is None:
        salt = generate_salt()
    dk = hashlib.pbkdf2_hmac(algorithm, password.encode(), salt, rounds, dklen=32)
    version = 1
    header = struct.pack(">BBI", version, {"sha256":1,"sha512":2}.get(algorithm,1), rounds)
    return base64.b64encode(header + salt + dk).decode()

def verify_password(password, stored_hash):
    raw = base64.b64decode(stored_hash)
    version, algo_id, rounds = struct.unpack(">BBI", raw[:6])
    algo = {1:"sha256",2:"sha512"}.get(algo_id,"sha256")
    salt = raw[6:22]
    stored_dk = raw[22:]
    dk = hashlib.pbkdf2_hmac(algo, password.encode(), salt, rounds, dklen=32)
    return dk == stored_dk

def benchmark(rounds_list=None):
    if rounds_list is None:
        rounds_list = [1000, 10000, 50000, 100000, 500000]
    print(f"{'Rounds':>10} {'Time (ms)':>10}")
    print("-" * 22)
    for r in rounds_list:
        t0 = time.time()
        hash_password("benchmark", rounds=r)
        ms = (time.time() - t0) * 1000
        print(f"{r:>10} {ms:>10.1f}")

def main():
    import argparse
    p = argparse.ArgumentParser(description="Password hashing utility")
    sub = p.add_subparsers(dest="cmd")
    h = sub.add_parser("hash", help="Hash a password")
    h.add_argument("password")
    h.add_argument("-r", "--rounds", type=int, default=100000)
    h.add_argument("-a", "--algorithm", choices=["sha256","sha512"], default="sha256")
    v = sub.add_parser("verify", help="Verify password against hash")
    v.add_argument("password")
    v.add_argument("hash_value")
    sub.add_parser("benchmark", help="Benchmark different round counts")
    args = p.parse_args()
    if args.cmd == "hash":
        print(hash_password(args.password, rounds=args.rounds, algorithm=args.algorithm))
    elif args.cmd == "verify":
        ok = verify_password(args.password, args.hash_value)
        print("OK" if ok else "FAIL")
        sys.exit(0 if ok else 1)
    elif args.cmd == "benchmark":
        benchmark()
    else:
        p.print_help()

if __name__ == "__main__":
    main()
