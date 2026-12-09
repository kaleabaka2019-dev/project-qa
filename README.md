# Project ቃ (Qa) v1.2 — Compressed Ethiopic Cryptographic Vault for macOS

**Project ቃ** is a zero-dependency, native macOS file and message vault written in C (~18 KB stripped binary). Built around bitwise rotation of an Amharic fidel seed (defaulting to **`ቃ` / `U+1243`**), it combines **Apple LZFSE pre-encryption compression**, custom **Base256 Ethiopic Unicode encoding**, and hardware-accelerated `CommonCrypto` (`SHA-256` + `HMAC-SHA256`).

---

## Key Features (v1.2)

* **Pre-Encryption LZFSE Compression (`<compression.h>`):** Compresses files using Apple's native LZFSE algorithm *before* encryption (with automatic fallback for already-compressed media), keeping `.qa` Amharic fidel files compact.
* **Ethiopic Fidel Seed & Base256 Encoding:** Uses any user-supplied Amharic fidel (`ቃ`, `ሀ`, `መ`, etc.) as a dynamic bit-rotation seed and encodes encrypted payloads into 256 valid, assigned Ge'ez Unicode characters (`U+1200–U+1350`) with zero missing glyphs.
* **Authenticated Encryption (Encrypt-then-MAC):** Generates a 16-byte hardware random nonce (`arc4random_buf`) per operation and seals every payload with a 32-byte `HMAC-SHA256` tag (`CCHmac`) verified via constant-time comparison to block tampering.
* **Zero-Trace Memory & Disk Hygiene:** Wipes sensitive keys and passwords from RAM using C11 `memset_s()` and overwrites plaintext files with random bytes and zeros before unlinking (`secure_shred`).
* **Triple Interface (CLI, Quick Msg & Native macOS App):** Supports instant clipboard message encryption (`qa msg`), file locking (`qa lock`), and native macOS pop-up dialogs (`qa gui` / `Project Qa.app`).

---

## Project Structure

```text
Project_Qa/
├── src/
│   └── qa.c          # Main v1.2 engine (LZFSE compression, Quick Msg, macOS GUI, Base256 Fidel codec)
├── archive/
│   ├── qa_proto1.c   # Prototype 1: 16-bit dynamic ቃ bit-slicing
│   ├── qa_proto2.c   # Prototype 2: SHA-256 key derivation + 8-bit compression
│   ├── qa_proto3.c   # Prototype 3: 100 MB throughput & 50.00% avalanche benchmark
│   ├── qa_proto4.c   # Prototype 4: Random nonces + HMAC-SHA256 tamper protection
│   └── qa_proto5.c   # Prototype 5: Base256 Ethiopic encoding + secure disk shredder
├── Makefile          # One-command size-optimized macOS build (-Oz -lcompression)
├── PORTFOLIO.md      # Resume & LinkedIn summary templates
├── LICENSE           # Dual License (GNU GPL v3 + Proprietary Commercial terms)
└── README.md         # Documentation
```

---

## Quick Start (macOS)

### Build from Source
```bash
make
```

### Usage
```bash
# Launch native macOS pop-up dialog (Quick Msg / Lock File / Unlock)
./build/qa gui

# Encrypt or decrypt a text message directly via clipboard
./build/qa msg "ቃ"

# LZFSE compress + lock a file into Amharic fidels (<file>.qa) and shred original
./build/qa lock "ቃ" secret.txt

# Verify HMAC authenticity, decompress & restore the original file
./build/qa unlock "ቃ" secret.txt.qa
```

---

## Security & Licensing
* **Security Disclaimer:** Project ቃ was engineered as an applied-cryptography and systems-programming project exploring bitwise ARX-style stream mixing, LZFSE compression, Unicode encoding, and macOS security APIs (`CommonCrypto`).
* **Dual License:** Open-source under **GNU GPL v3**; commercial/proprietary integration requires a commercial license from the author (`Kaleab`).
