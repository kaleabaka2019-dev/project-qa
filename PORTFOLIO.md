# Project ቃ — Portfolio & Resume Descriptions

## LinkedIn Project Description
**Project ቃ (Qa) — Ultra-Compact Ethiopic Cryptographic Vault for macOS**
Built a zero-dependency, native macOS file and message encryption utility in C (~18 KB stripped binary) centered around bitwise rotation of an Amharic fidel seed (`ቃ` / `U+1243`). Engineered a custom Base256 Ethiopic Unicode encoder (`U+1200–U+1350`) paired with Apple CommonCrypto (`SHA-256` key derivation, hardware random nonces, and `HMAC-SHA256` tamper verification), achieving ~1.5 GB/s stream throughput with secure RAM wiping (`memset_s`) and disk shredding.

## Resume / CV Bullet Points
* **Project ቃ — Native macOS Cryptographic Vault (C, CommonCrypto, macOS AppKit)**
  * Architected a standalone **18 KB** C encryption engine and native macOS `.app` bundle with zero third-party dependencies, achieving **~1.5 GB/s** throughput on Apple Silicon.
  * Designed a custom **Base256 Ethiopic Unicode codec** that encodes encrypted binary payloads into 256 valid Ge'ez characters (`U+1200–U+1350`) alongside Encrypt-then-MAC authentication (`HMAC-SHA256`) and hardware nonces (`arc4random_buf`).
  * Implemented zero-trace memory and disk hygiene using C11 `memset_s()` RAM wiping and multi-pass file shredding.

## One-Liner (GitHub / Portfolio Card)
> **Project ቃ:** An 18 KB, zero-dependency macOS cryptographic vault written in C that transforms files and messages into tamper-proof Amharic fidel text at ~1.5 GB/s.
