#!/usr/bin/env python3
"""
hashguard - a small password & hash utility (standard library only).

Commands:
  hash      Hash text or a file with a chosen algorithm
  verify    Check a file against an expected hash (integrity check)
  identify  Guess the likely hash type from its format
  strength  Estimate password strength (entropy + common-pattern checks)
  generate  Generate a cryptographically secure random password
  derive    Hash a password safely with PBKDF2 (salted, slow) and verify it
"""

import argparse
import base64
import getpass
import hashlib
import hmac
import math
import os
import re
import secrets
import string
import sys

CHUNK = 1024 * 1024
ALGOS = ["md5", "sha1", "sha256", "sha384", "sha512", "sha3_256", "blake2b"]

# Small sample of very common passwords. For real use, load a larger list
# (e.g. a top-100k file) via --wordlist.
COMMON = {
    "password", "123456", "12345678", "123456789", "qwerty", "abc123",
    "letmein", "welcome", "admin", "iloveyou", "monkey", "dragon",
    "football", "123123", "password1", "pakistan", "qwerty123", "000000",
}

# Common "leetspeak" substitutions, so P@ssw0rd is treated like password.
LEET = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "0": "o",
                      "$": "s", "5": "s", "7": "t"})


def die(message: str):
    """Print a clean error message and exit (no traceback)."""
    sys.exit(f"hashguard: error: {message}")


# ---------- hashing ----------
def hash_bytes(data: bytes, algo: str) -> str:
    h = hashlib.new(algo)
    h.update(data)
    return h.hexdigest()


def hash_file(path: str, algo: str) -> str:
    """Hash a file in chunks. Exits with a clean message on file problems."""
    h = hashlib.new(algo)
    try:
        with open(path, "rb") as f:
            while chunk := f.read(CHUNK):
                h.update(chunk)
    except FileNotFoundError:
        die(f"file not found: {path}")
    except IsADirectoryError:
        die(f"this is a folder, not a file: {path}")
    except PermissionError:
        die(f"permission denied: {path}")
    except OSError as e:
        die(f"could not read {path}: {e.strerror}")
    return h.hexdigest()


def cmd_hash(args):
    if args.file:
        print(f"{args.algo}  {hash_file(args.file, args.algo)}  {args.file}")
    else:
        text = args.text if args.text is not None else sys.stdin.read().rstrip("\n")
        print(f"{args.algo}  {hash_bytes(text.encode(), args.algo)}")


def cmd_verify(args):
    actual = hash_file(args.file, args.algo)
    # constant-time comparison
    ok = hmac.compare_digest(actual.lower(), args.expected.strip().lower())
    print(f"Computed : {actual}")
    print(f"Expected : {args.expected.strip().lower()}")
    print("RESULT   : MATCH - file is intact" if ok else
          "RESULT   : MISMATCH - file changed or corrupted!")
    sys.exit(0 if ok else 1)


# ---------- identify ----------
def identify(h: str):
    h = h.strip()
    guesses = []
    if re.fullmatch(r"\$2[aby]?\$\d{2}\$[./A-Za-z0-9]{53}", h):
        guesses.append("bcrypt")
    elif h.startswith("$argon2"):
        guesses.append("Argon2")
    elif h.startswith("$6$"):
        guesses.append("SHA-512 crypt (Linux)")
    elif h.startswith("$5$"):
        guesses.append("SHA-256 crypt (Linux)")
    elif h.startswith("$1$"):
        guesses.append("MD5 crypt (legacy)")
    elif re.fullmatch(r"[a-fA-F0-9]+", h):
        by_len = {
            32: "MD5 / NTLM (both 32 hex chars)",
            40: "SHA-1",
            56: "SHA-224 / SHA3-224",
            64: "SHA-256 / SHA3-256 / BLAKE2s",
            96: "SHA-384 / SHA3-384",
            128: "SHA-512 / SHA3-512 / BLAKE2b",
        }
        if len(h) in by_len:
            guesses.append(by_len[len(h)])
    return guesses


def cmd_identify(args):
    g = identify(args.hash)
    if not g:
        print("Unknown format.")
        return
    print("Likely type(s):", ", ".join(g))
    print("Note: length/format only suggests a type; it cannot prove it.")
    weak = [x for x in g if any(k in x for k in ("MD5", "SHA-1", "legacy"))]
    if weak:
        print("Warning: this looks like a weak/legacy hash - not suitable for storing passwords.")


# ---------- strength ----------
def charset_size(pw: str) -> int:
    size = 0
    if re.search(r"[a-z]", pw): size += 26
    if re.search(r"[A-Z]", pw): size += 26
    if re.search(r"\d", pw): size += 10
    if re.search(r"[^\w]|_", pw): size += 32
    return size


def cmd_strength(args):
    pw = args.password or getpass.getpass("Password (hidden): ")
    common = set(COMMON)
    if args.wordlist:
        try:
            with open(args.wordlist, encoding="utf-8", errors="ignore") as f:
                common |= {line.strip().lower() for line in f}
        except OSError as e:
            die(f"could not read wordlist {args.wordlist}: {e.strerror}")

    entropy = len(pw) * math.log2(charset_size(pw) or 1)
    issues = []
    if len(pw) < 12:
        issues.append("shorter than 12 characters")
    if pw.lower() in common:
        issues.append("appears in a common-password list")
    if re.search(r"(.)\1{2,}", pw):
        issues.append("repeated characters (e.g. aaa)")
    if re.search(r"(0123|1234|2345|3456|4567|5678|6789|abcd|qwer)", pw.lower()):
        issues.append("contains a simple sequence")
    # Catch common passwords disguised with extra digits/symbols or
    # leetspeak, e.g. Password123!, P@ssw0rd, welcome2024
    stripped = re.sub(r"[\d\W_]+$", "", pw.lower())   # drop trailing digits/symbols
    core = stripped.translate(LEET)                      # undo leetspeak
    disguised = (core in common or pw.lower().translate(LEET) in common) \
        and pw.lower() not in common
    if disguised:
        issues.append("a common password with digits/symbols/substitutions "
                      "added (e.g. Password123!)")
    if re.fullmatch(r"[A-Za-z]+\d{1,4}[^\w\s]?", pw):
        issues.append("word followed by digits is a very common pattern")

    if pw.lower() in common:
        rating = "VERY WEAK"
    elif entropy < 40 or len(pw) < 8:
        rating = "WEAK"
    elif entropy < 60:
        rating = "FAIR"
    elif entropy < 80:
        rating = "STRONG"
    else:
        rating = "VERY STRONG"
    if issues and rating in ("STRONG", "VERY STRONG"):
        rating = "FAIR"  # patterns reduce real-world strength
    if disguised and rating != "VERY WEAK":
        rating = "WEAK"  # an attacker's wordlist already covers these tricks

    print(f"Length        : {len(pw)}")
    print(f"Est. entropy  : {entropy:.1f} bits (upper bound for random passwords)")
    print(f"Rating        : {rating}")
    for i in issues:
        print(f"  - {i}")
    if not issues and rating != "VERY WEAK":
        print("  No obvious weaknesses found. A long unique passphrase is best.")


# ---------- generate ----------
def cmd_generate(args):
    alphabet = string.ascii_letters + string.digits
    if not args.no_symbols:
        alphabet += "!@#$%^&*()-_=+[]{}"
    for _ in range(args.count):
        while True:
            pw = "".join(secrets.choice(alphabet) for _ in range(args.length))
            if (any(c.islower() for c in pw) and any(c.isupper() for c in pw)
                    and any(c.isdigit() for c in pw)):
                break
        print(pw)


# ---------- derive (safe password hashing) ----------
ITERATIONS = 600_000  # OWASP guidance for PBKDF2-HMAC-SHA256


def make_hash(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return "pbkdf2_sha256${}${}${}".format(
        ITERATIONS, base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


def check_hash(password: str, stored: str) -> bool:
    try:
        _, iters, salt_b64, dk_b64 = stored.strip().split("$")
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, int(iters))
    except (ValueError, TypeError):
        die("stored hash is not in the expected format "
            "(pbkdf2_sha256$iterations$salt$hash)")
    return hmac.compare_digest(dk, expected)


def cmd_derive(args):
    if args.check:
        pw = getpass.getpass("Password to check (hidden): ")
        ok = check_hash(pw, args.check)
        print("Password MATCHES" if ok else "Password does NOT match")
        sys.exit(0 if ok else 1)
    pw = getpass.getpass("Password to hash (hidden): ")
    print(make_hash(pw))


# ---------- CLI ----------
def build_parser():
    p = argparse.ArgumentParser(prog="hashguard", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("hash", help="hash text or a file")
    s.add_argument("text", nargs="?", help="text to hash (or pipe via stdin)")
    s.add_argument("-f", "--file", help="hash this file instead")
    s.add_argument("-a", "--algo", choices=ALGOS, default="sha256")
    s.set_defaults(fn=cmd_hash)

    s = sub.add_parser("verify", help="verify a file against an expected hash")
    s.add_argument("file")
    s.add_argument("expected", help="expected hex digest")
    s.add_argument("-a", "--algo", choices=ALGOS, default="sha256")
    s.set_defaults(fn=cmd_verify)

    s = sub.add_parser("identify", help="guess hash type from format")
    s.add_argument("hash")
    s.set_defaults(fn=cmd_identify)

    s = sub.add_parser("strength", help="check password strength")
    s.add_argument("password", nargs="?", help="omit to be prompted securely")
    s.add_argument("--wordlist", help="extra common-password file (one per line)")
    s.set_defaults(fn=cmd_strength)

    s = sub.add_parser("generate", help="generate secure random passwords")
    s.add_argument("-l", "--length", type=int, default=16)
    s.add_argument("-n", "--count", type=int, default=1)
    s.add_argument("--no-symbols", action="store_true")
    s.set_defaults(fn=cmd_generate)

    s = sub.add_parser("derive", help="salted PBKDF2 password hashing / checking")
    s.add_argument("--check", metavar="STORED_HASH",
                   help="verify a password against a stored hash")
    s.set_defaults(fn=cmd_derive)
    return p


def main():
    args = build_parser().parse_args()
    if getattr(args, "length", 16) < 8:
        sys.exit("Length must be at least 8.")
    args.fn(args)


if __name__ == "__main__":
    main()
