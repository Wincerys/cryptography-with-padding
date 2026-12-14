# Applied Cryptography: AES, RSA and Hybrid Encryption

[![CI](https://github.com/Wincerys/cryptography-with-padding/actions/workflows/ci.yml/badge.svg)](https://github.com/Wincerys/cryptography-with-padding/actions/workflows/ci.yml)

> ⚠️ **ACADEMIC INTEGRITY NOTICE**  
> This is an **individual university assignment** completed for **RMIT University - COSC2536: Security in Computing and Information Technology**.  
> **DO NOT COPY OR REUSE THIS CODE FOR ACADEMIC SUBMISSIONS.**  
> This repository is public for **employment portfolio purposes only**.

---

## 🎓 Project Information

**Course:** COSC2536 - Security in Computing and Information Technology  
**Institution:** RMIT University  
**Semester:** Semester 2, 2024  
**Project Type:** Individual Assignment  
**Grade Received:** Credit (CR)

---

## 📋 Overview

Four Python scripts that apply standard cryptographic primitives to encrypt, decrypt and sign files, using the `cryptography` and `pycryptodome` libraries:

| Script | What it does |
|--------|--------------|
| `task1-aes-cbc.py` | Derives a 256-bit AES key from a password with PBKDF2-HMAC-SHA256 (random 16-byte salt, 100,000 iterations), encrypts a file with AES-CBC and PKCS7 padding, stores `salt + IV + ciphertext`, then decrypts it back |
| `task2-aes-cbc.py` | Reads a hex-encoded AES key and AES-CBC ciphertext from `input/task2.txt`, takes the IV from the first 16 bytes, decrypts, and removes the PKCS7 padding |
| `task3-rsa.py` | Generates a 2048-bit RSA key pair, encrypts and decrypts a file with RSA-OAEP (SHA-256), times the round trip, and signs and verifies a message with PKCS#1 v1.5 signatures over SHA-256 |
| `task4-hybrid.py` | Hybrid encryption: encrypts the message with a random 256-bit AES key (CFB mode), encrypts that AES key with a 2048-bit RSA public key using OAEP, and writes `RSA(AES key) + IV + ciphertext` to one file. Decryption needs only that file and the private key |

---

## 🛠️ Concepts Covered

- Symmetric encryption (AES) and block cipher modes (CBC, CFB)
- Padding schemes: PKCS7 for block ciphers, OAEP for RSA
- Password-based key derivation (PBKDF2) with salts
- Public-key encryption and key serialisation (PEM)
- Digital signatures and verification
- Hybrid encryption: combining fast symmetric encryption with RSA key exchange

---

## 🚀 Running the Scripts

Requires Python 3.10 or later.

```bash
git clone https://github.com/Wincerys/cryptography-with-padding.git
cd cryptography-with-padding
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python3 task1-aes-cbc.py
python3 task2-aes-cbc.py
python3 task3-rsa.py
python3 task4-hybrid.py
```

Each script reads from `input/` and creates `output/` and `keys/` next to
itself if they don't exist, so you can run it from any folder:

| Script | Reads | Writes |
|--------|-------|--------|
| `task1-aes-cbc.py` | `input/task1.txt` | `output/encrypted_task1.txt` (salt + IV + ciphertext), `output/decrypted_task1.txt` |
| `task2-aes-cbc.py` | `input/task2.txt` | `output/decrypted_task2.txt` |
| `task3-rsa.py` | `input/task3.txt` | `keys/*_task3.pem`, `output/encrypted_task3.txt`, `output/decrypted_task3.txt` |
| `task4-hybrid.py` | `input/task1.txt` | `keys/*_task4.pem`, `output/encrypted_task4.txt`, `output/decrypted_task4.txt` |

> **Note:** These are teaching exercises, not production tools:
> - Task 1's password is hard-coded.
> - Task 3 encrypts the file directly with RSA-OAEP, so the input can be at most 190 bytes with a 2048-bit key. Task 4's hybrid approach removes that limit.
> - The generated private keys are saved unencrypted. `output/` and `keys/` are in `.gitignore`, so they're never committed.

---

## 🧪 Tests

```bash
pip install -r requirements-dev.txt
pytest
```

The tests check:
- Each task's encryption round trip.
- Task 1 uses a fresh salt and IV every time.
- A wrong password, or a different private key, doesn't recover the plaintext.
- Task 3's signatures reject a changed message.
- Every script runs from a fresh copy with no `output/` or `keys/` folder.

GitHub Actions runs the tests on every push. It uses Python 3.10 with the
oldest supported library versions, and Python 3.14 with the latest.

---

## 📧 Contact

**Jatanjeet Singh**  
📧 Email: jsgk1056@gmail.com  
💼 LinkedIn: [linkedin.com/in/jatanjeet-singh](https://www.linkedin.com/in/jatanjeet-singh-317961332/)  
🐙 GitHub: [github.com/Wincerys](https://github.com/Wincerys)

---

*Course material referenced in the code comments is from RMIT University's Security in Computing and Information Technology (2024) lectorials and practical code archives.*
