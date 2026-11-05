# Applied Cryptography: AES, RSA and Hybrid Encryption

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
| `task2-aes-cbc.py` | Decrypts a supplied hex-encoded AES-CBC ciphertext with a given key, extracting the IV from the first 16 bytes and removing PKCS7 padding |
| `task3-rsa.py` | Generates a 2048-bit RSA key pair, encrypts and decrypts a file with RSA-OAEP (SHA-256), times the round trip, and signs and verifies a message with PKCS#1 v1.5 signatures over SHA-256 |
| `task4-hybrid.py` | Hybrid encryption: encrypts the message with a random 256-bit AES key (CFB mode), then encrypts that AES key with a 2048-bit RSA public key using OAEP, and reverses both steps to decrypt |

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

```bash
pip install cryptography pycryptodome

# The scripts write to these folders, so create them first
mkdir -p output keys

python3 task1-aes-cbc.py
python3 task2-aes-cbc.py
python3 task3-rsa.py
python3 task4-hybrid.py
```

Input text files are in `input/`. Encrypted and decrypted outputs are written to `output/`, and generated RSA keys to `keys/`.

---

## 📧 Contact

**Jatanjeet Singh**  
📧 Email: jsgk1056@gmail.com  
💼 LinkedIn: [linkedin.com/in/jatanjeet-singh](https://www.linkedin.com/in/jatanjeet-singh-317961332/)  
🐙 GitHub: [github.com/Wincerys](https://github.com/Wincerys)

---

*Course material referenced in the code comments is from RMIT University's Security in Computing and Information Technology (2024) lectorials and practical code archives.*
