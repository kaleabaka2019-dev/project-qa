#include <CommonCrypto/CommonCrypto.h>
#include <CommonCrypto/CommonHMAC.h>
#include <readpassphrase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NONCE_LEN 16
#define TAG_LEN   32

static inline uint32_t rotl32(uint32_t val, int shift) {
    shift &= 31;
    return (val << shift) | (val >> (32 - shift));
}

// Convert UTF-8 Amharic fidel bytes into a 32-bit seed
uint32_t fidel_to_seed(const char *fidel) {
    uint32_t seed = 0;
    size_t len = strlen(fidel);
    for (size_t i = 0; i < len && i < 4; i++) {
        seed = (seed << 8) | (uint8_t)fidel[i];
    }
    return seed;
}

// Derive Encryption Key + MAC Key from Fidel + Password + Nonce
void derive_keys(const char *fidel, const char *pass, const uint8_t nonce[NONCE_LEN],
                 uint8_t enc_key[32], uint8_t mac_key[32]) {
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    CC_SHA256_Update(&ctx, "POM_ENC:", 8);
    CC_SHA256_Update(&ctx, nonce, NONCE_LEN);
    CC_SHA256_Update(&ctx, fidel, (CC_LONG)strlen(fidel));
    CC_SHA256_Update(&ctx, pass, (CC_LONG)strlen(pass));
    CC_SHA256_Final(enc_key, &ctx);

    CC_SHA256_Init(&ctx);
    CC_SHA256_Update(&ctx, "POM_MAC:", 8);
    CC_SHA256_Update(&ctx, nonce, NONCE_LEN);
    CC_SHA256_Update(&ctx, fidel, (CC_LONG)strlen(fidel));
    CC_SHA256_Update(&ctx, pass, (CC_LONG)strlen(pass));
    CC_SHA256_Final(mac_key, &ctx);
}

// Core ቃ Chopping Stream
void qa_chop_stream(uint8_t *buf, size_t len, uint32_t fidel_seed, const uint8_t enc_key[32]) {
    const uint32_t *k32 = (const uint32_t *)enc_key;
    for (size_t i = 0; i < len; i++) {
        uint32_t block_idx = (uint32_t)(i / 4);
        int byte_lane = (int)(i % 4);
        int angle = (k32[block_idx & 7] + block_idx) & 31;
        uint32_t slice = rotl32(fidel_seed, angle) ^ k32[(block_idx * 5) & 7] ^ (block_idx * 0x9E3779B9U);
        buf[i] ^= (uint8_t)((slice >> (byte_lane * 8)) & 0xFF);
    }
}

// Map 1 byte (0-255) -> Valid Assigned Ethiopic Unicode Fidel (UTF-8, 3 bytes)
void byte_to_fidel_utf8(uint8_t b, uint8_t out[3]) {
    // Shift into U+1200..U+1357 avoiding unassigned slots cleanly by using U+1200..U+12FF + offset
    uint16_t cp = 0x1200 + b;
    // Skip the few unassigned Ethiopic codepoints so every symbol renders cleanly on macOS
    if (cp >= 0x1248) cp += 8;
    if (cp >= 0x1258) cp += 8;
    if (cp >= 0x1288) cp += 8;
    if (cp >= 0x12B8) cp += 8;
    if (cp >= 0x12C8) cp += 8;
    if (cp >= 0x12D8) cp += 8;

    out[0] = (uint8_t)(0xE0 | ((cp >> 12) & 0x0F));
    out[1] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
    out[2] = (uint8_t)(0x80 | (cp & 0x3F));
}

// Decode 3-byte UTF-8 Ethiopic Fidel back -> 1 byte (0-255)
int fidel_utf8_to_byte(const uint8_t in[3], uint8_t *out_byte) {
    if ((in[0] & 0xF0) != 0xE0 || (in[1] & 0xC0) != 0x80 || (in[2] & 0xC0) != 0x80) return 0;
    uint16_t cp = (uint16_t)(((in[0] & 0x0F) << 12) | ((in[1] & 0x3F) << 6) | (in[2] & 0x3F));

    if (cp >= 0x12D8 + 48) cp -= 48;
    else if (cp >= 0x12C8 + 40) cp -= 40;
    else if (cp >= 0x12B8 + 32) cp -= 32;
    else if (cp >= 0x1288 + 24) cp -= 24;
    else if (cp >= 0x1258 + 16) cp -= 16;
    else if (cp >= 0x1248 + 8)  cp -= 8;

    if (cp < 0x1200 || cp > 0x12FF) return 0;
    *out_byte = (uint8_t)(cp - 0x1200);
    return 1;
}

int secure_compare(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) diff |= (a[i] ^ b[i]);
    return diff == 0;
}

// Overwrite plain file with random bytes + zeros before deleting
void secure_shred(const char *path) {
    FILE *f = fopen(path, "r+b");
    if (!f) { perror("Cannot shred file"); return; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz > 0) {
        uint8_t *wipe = malloc((size_t)sz);
        if (wipe) {
            arc4random_buf(wipe, (size_t)sz);
            fseek(f, 0, SEEK_SET);
            fwrite(wipe, 1, (size_t)sz, f);
            fflush(f);
            memset_s(wipe, (size_t)sz, 0, (size_t)sz);
            fseek(f, 0, SEEK_SET);
            fwrite(wipe, 1, (size_t)sz, f);
            fflush(f);
            free(wipe);
        }
    }
    fclose(f);
    unlink(path);
    printf("SHREDDED & DELETED '%s' (%ld bytes wiped from disk)\n", path, sz);
}

int main(int argc, char *argv[]) {
    if (argc == 3 && strcmp(argv[1], "shred") == 0) {
        secure_shred(argv[2]);
        return 0;
    }

    if (argc != 5 || (strcmp(argv[1], "lock") != 0 && strcmp(argv[1], "unlock") != 0)) {
        printf("Usage:\n");
        printf("  ./qa_proto5 lock   <fidel> <input_file> <output.pom>\n");
        printf("  ./qa_proto5 unlock <fidel> <input.pom>  <restored_file>\n");
        printf("  ./qa_proto5 shred  <plain_file>\n");
        return 1;
    }

    const char *mode = argv[1];
    const char *fidel = argv[2];
    const char *in_path = argv[3];
    const char *out_path = argv[4];

    char pass[128];
    if (!readpassphrase("Enter secret password (hidden): ", pass, sizeof(pass), RPP_ECHO_OFF)) {
        printf("Password entry cancelled.\n");
        return 1;
    }

    FILE *fin = fopen(in_path, "rb");
    if (!fin) { perror("Cannot open input file"); memset_s(pass, sizeof(pass), 0, sizeof(pass)); return 1; }
    fseek(fin, 0, SEEK_END);
    long fsize = ftell(fin);
    fseek(fin, 0, SEEK_SET);

    uint32_t fidel_seed = fidel_to_seed(fidel);
    uint8_t enc_key[32], mac_key[32];

    if (strcmp(mode, "lock") == 0) {
        size_t total_raw = NONCE_LEN + (size_t)fsize + TAG_LEN;
        uint8_t *raw = malloc(total_raw);
        if (!raw) { fclose(fin); return 1; }

        arc4random_buf(raw, NONCE_LEN);
        if (fsize > 0) fread(raw + NONCE_LEN, 1, (size_t)fsize, fin);
        fclose(fin);

        derive_keys(fidel, pass, raw, enc_key, mac_key);
        qa_chop_stream(raw + NONCE_LEN, (size_t)fsize, fidel_seed, enc_key);

        CCHmacContext hctx;
        CCHmacInit(&hctx, kCCHmacAlgSHA256, mac_key, 32);
        CCHmacUpdate(&hctx, raw, NONCE_LEN + (size_t)fsize);
        CCHmacFinal(&hctx, raw + NONCE_LEN + (size_t)fsize);

        // Encode entire locked payload into pure Amharic Fidel UTF-8 text
        FILE *fout = fopen(out_path, "wb");
        uint8_t utf8_char[3];
        for (size_t i = 0; i < total_raw; i++) {
            byte_to_fidel_utf8(raw[i], utf8_char);
            fwrite(utf8_char, 1, 3, fout);
        }
        fclose(fout);

        printf("LOCKED -> '%s' (%zu Amharic fidel symbols written!)\n", out_path, total_raw);
        memset_s(raw, total_raw, 0, total_raw);
        free(raw);
    } else {
        if (fsize < (NONCE_LEN + TAG_LEN) * 3 || (fsize % 3) != 0) {
            printf("ERROR: Invalid .pom fidel structure.\n");
            fclose(fin);
            return 1;
        }
        size_t total_raw = (size_t)fsize / 3;
        size_t cipher_len = total_raw - NONCE_LEN - TAG_LEN;
        uint8_t *fidel_buf = malloc((size_t)fsize);
        uint8_t *raw = malloc(total_raw);
        fread(fidel_buf, 1, (size_t)fsize, fin);
        fclose(fin);

        for (size_t i = 0; i < total_raw; i++) {
            if (!fidel_utf8_to_byte(fidel_buf + (i * 3), &raw[i])) {
                printf("ERROR: Corrupted fidel character at position %zu.\n", i);
                free(fidel_buf); free(raw);
                return 1;
            }
        }
        free(fidel_buf);

        derive_keys(fidel, pass, raw, enc_key, mac_key);

        uint8_t calc_tag[TAG_LEN];
        CCHmacContext hctx;
        CCHmacInit(&hctx, kCCHmacAlgSHA256, mac_key, 32);
        CCHmacUpdate(&hctx, raw, NONCE_LEN + cipher_len);
        CCHmacFinal(&hctx, calc_tag);

        if (!secure_compare(raw + NONCE_LEN + cipher_len, calc_tag, TAG_LEN)) {
            printf("SECURITY ALERT: Wrong fidel, wrong password, or .pom file tampered with!\n");
            memset_s(raw, total_raw, 0, total_raw);
            free(raw);
            return 1;
        }

        qa_chop_stream(raw + NONCE_LEN, cipher_len, fidel_seed, enc_key);

        FILE *fout = fopen(out_path, "wb");
        if (cipher_len > 0) fwrite(raw + NONCE_LEN, 1, cipher_len, fout);
        fclose(fout);

        printf("UNLOCKED '%s' -> '%s' (%zu bytes verified authentic!)\n", in_path, out_path, cipher_len);
        memset_s(raw, total_raw, 0, total_raw);
        free(raw);
    }

    memset_s(pass, sizeof(pass), 0, sizeof(pass));
    memset_s(enc_key, 32, 0, 32);
    memset_s(mac_key, 32, 0, 32);
    return 0;
}
