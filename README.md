# hashguard

**A lightweight command-line toolkit for hashing, file-integrity checking, password-strength analysis, and secure password handling.**

HashGuard is written in pure Python (standard library only), so it installs in seconds and runs anywhere Python 3 does. It was built as a learning and defensive-security tool to demonstrate good password-security practices such as salted, slow hashing with PBKDF2.

## Features

| Command    | What it does                                                                 |
|------------|------------------------------------------------------------------------------|
| `hash`     | Hash text or a file (MD5, SHA-1, SHA-256, SHA-384, SHA-512, SHA3-256, BLAKE2b) |
| `verify`   | Check a file against an expected hash to confirm integrity                   |
| `identify` | Guess a hash type from its format and warn about weak/legacy algorithms      |
| `strength` | Estimate password entropy and flag common passwords and weak patterns        |
| `generate` | Create cryptographically secure random passwords                             |
| `derive`   | Hash a password with a random salt + PBKDF2-HMAC-SHA256 (600,000 iterations) and verify it later |

## Requirements

- Python **3.8 or newer** (3.10+ recommended)
- No third-party packages (see `requirements.txt`)

## Installation

### 1. Check Python is installed

```bash
python3 --version
```

If Python is missing:

```bash
# Ubuntu / Debian / Kali
sudo apt update && sudo apt install -y python3 python3-pip python3-venv git

# Fedora
sudo dnf install -y python3 python3-pip git

# macOS (Homebrew)
brew install python git

# Windows: download Python from https://www.python.org/downloads/
# and tick "Add Python to PATH" during installation.
```

### 2. Get the project

```bash
git clone https://github.com/<your-username>/hashguard.git
cd hashguard
```

Or simply download `hashguard.py` into a folder and open a terminal there.

### 3. (Optional) Create a virtual environment

```bash
# Linux / macOS
python3 -m venv venv
source venv/bin/activate

# Windows (PowerShell)
python -m venv venv
venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

(HashGuard has no runtime dependencies, so this step installs nothing required.)

### 5. Make the script executable (Linux / macOS, optional)

```bash
chmod +x hashguard.py
```

### 6. Verify the installation

```bash
python3 hashguard.py --help
```

## Usage

### Hash text or a file

```bash
python3 hashguard.py hash "hello world"
python3 hashguard.py hash "hello world" -a sha512
python3 hashguard.py hash -f path/to/file.iso -a sha256
echo "piped text" | python3 hashguard.py hash
```

### Verify file integrity

```bash
python3 hashguard.py verify file.iso <expected_sha256_hash>
python3 hashguard.py verify file.iso <expected_md5_hash> -a md5
```

Exit code is `0` on match and `1` on mismatch, so it works in scripts.

### Identify a hash type

```bash
python3 hashguard.py identify 5f4dcc3b5aa765d61d8327deb882cf99
```

### Check password strength

```bash
python3 hashguard.py strength                 # prompts securely (input hidden)
python3 hashguard.py strength "MyP@ssw0rd"    # note: visible in shell history
python3 hashguard.py strength --wordlist common-passwords.txt
```

> Tip: prefer the hidden prompt so the password does not end up in your shell history.

### Generate secure passwords

```bash
python3 hashguard.py generate                 # one 16-character password
python3 hashguard.py generate -l 24 -n 5      # five 24-character passwords
python3 hashguard.py generate --no-symbols    # letters and digits only
```

### Safely hash and verify a password

```bash
python3 hashguard.py derive
# -> pbkdf2_sha256$600000$<salt>$<hash>

python3 hashguard.py derive --check 'pbkdf2_sha256$600000$<salt>$<hash>'
```

## Install as a global command (optional)

```bash
# Linux / macOS
sudo cp hashguard.py /usr/local/bin/hashguard
hashguard --help
```

## Security notes

- MD5 and SHA-1 are included for **checksums and compatibility only**. Do not use them to store passwords.
- The entropy figure is an upper-bound estimate that assumes a random password; human-chosen passwords are usually weaker.
- `derive` uses PBKDF2 from the standard library. For production systems, consider Argon2id or bcrypt through a maintained library.
- Use this tool only on data and systems you own or are authorised to test.

## Project structure

```
hashguard/
├── hashguard.py        # the tool
├── README.md
├── LICENSE
└── requirements.txt
```

## Contributing

Issues and pull requests are welcome. Please keep contributions defensive and educational in scope.

## License

Released under the MIT License. See [LICENSE](LICENSE) for details.
## GUI (Dashboard)

HashGuard ka ek graphical interface bhi hai, jis mein password strength check, file hashing aur file verification ek dashboard mein nazar aati hai. Is se HTML report bhi export hoti hai.

![HashGuard GUI](screenshot.png)

**Chalane ka tareeqa:**

    pip install -r requirements.txt
    py hashguard_gui.py
