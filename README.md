# Project ቃ (Qa) — Ultra-Compact Ethiopic Cryptographic Vault for macOS

**Project ቃ** is a zero-dependency, native macOS cryptographic file and message vault written in C. Built around bitwise rotation of an Amharic fidel seed (defaulting to **`ቃ` / `U+1243`**), it combines custom Ethiopic Base256 encoding with Apple's hardware-accelerated `CommonCrypto` (`SHA-256` + `HMAC-SHA256`) into a stripped **~16 KB** binary.

---

## Key Features

* **Ethiopic Fidel Seed & Base256 Encoding:** Uses any user-supplied Amharic fidel (`ቃ`, `ሀ`, `መ`, etc.) as a dynamic bit-rotation seed and encodes encrypted payloads into 256 valid, assigned Ge'ez Unicode characters (`U+1200–U+1350`) with zero missing glyphs.
* **Authenticated Encryption (Encrypt-then-MAC):** Generates a 16-byte hardware random nonce (`arc4random_buf`) per operation and seals every payload with a 32-byte `HMAC-SHA256` tag (`CCHmac`) verified via constant-time comparison to block tampering.
* **Zero-Trace Memory & Disk Hygiene:** Wipes sensitive keys and passwords from RAM using C11 `memset_s()` and overwrites plaintext files with random bytes and zeros before unlinking (`secure_shred`).
* **Dual Interface (CLI + Native macOS Pop-Up):** Supports instant clipboard message encryption (`qa msg`), file locking (`qa lock`), and native macOS GUI dialogs (`qa gui` / `Project Qa.app`) without third-party frameworks.
* **High Throughput & Minimal Footprint:** Compiles to **< 20 KB** stripped and achieves **~1.5 GB/s** stream throughput on Apple Silicon.

---

## Project Structure

```text
Project_Qa/
├── src/
│   └── qa.c          # Main v1.1 engine (CLI, Quick Msg, macOS GUI, Base256 Fidel codec)
├── archive/
│   ├── qa_proto1.c   # Prototype 1: 16-bit dynamic ቃ bit-slicing
│   ├── qa_proto2.c   # Prototype 2: SHA-256 key derivation + 8-bit compression
│   ├── qa_proto3.c   # Prototype 3: 100 MB throughput & 50.00% avalanche benchmark
│   ├── qa_proto4.c   # Prototype 4: Random nonces + HMAC-SHA256 tamper protection
│   └── qa_proto5.c   # Prototype 5: Base256 Ethiopic encoding + secure disk shredder
├── Makefile          # One-command size-optimized macOS build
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

# Lock a file into pure Amharic fidels (<file>.qa) and shred the original
./build/qa lock "ቃ" secret.txt

# Verify HMAC authenticity and restore the original file
./build/qa unlock "ቃ" secret.txt.qa
```

---

## Security Disclaimer
Project ቃ was engineered as an experimental systems-programming and applied-cryptography project exploring bitwise ARX-style stream mixing, Unicode encoding, and macOS security APIs. While it utilizes audited `CommonCrypto` primitives (`SHA-256`, `HMAC-SHA256`, and `arc4random_buf`) for key derivation, nonces, and authentication, custom stream-mixing constructions should not replace peer-reviewed standards such as AES-256-GCM or ChaCha20-Poly1305 for critical production secrets.
