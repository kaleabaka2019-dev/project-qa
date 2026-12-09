#include <CommonCrypto/CommonCrypto.h>
#include <CommonCrypto/CommonHMAC.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

// Derive separate Encryption Key + Authentication (HMAC) Key from Fidel + Password + Nonce
void derive_keys(const char *fidel, const char *pass, const uint8_t nonce[NONCE_LEN],
                 uint8_t enc_key[32], uint8_t mac_key[32]) {
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    CC_SHA256_Update(&ctx, "ENC:", 4);
    CC_SHA256_Update(&ctx, nonce, NONCE_LEN);
    CC_SHA256_Update(&ctx, fidel, (CC_LONG)strlen(fidel));
    CC_SHA256_Update(&ctx, pass, (CC_LONG)strlen(pass));
    CC_SHA256_Final(enc_key, &ctx);

    CC_SHA256_Init(&ctx);
    CC_SHA256_Update(&ctx, "MAC:", 4);
    CC_SHA256_Update(&ctx, nonce, NONCE_LEN);
    CC_SHA256_Update(&ctx, fidel, (CC_LONG)strlen(fidel));
    CC_SHA256_Update(&ctx, pass, (CC_LONG)strlen(pass));
    CC_SHA256_Final(mac_key, &ctx);
}

// Fast ቃ Chopping Cipher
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

// Constant-time memory compare (prevents timing attacks on HMAC tag)
int secure_compare(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) diff |= (a[i] ^ b[i]);
    return diff == 0;
}

int main(int argc, char *argv[]) {
    if (argc != 6 || (strcmp(argv[1], "lock") != 0 && strcmp(argv[1], "unlock") != 0)) {
        printf("Usage:\n");
        printf("  ./qa_proto4 lock   <fidel> <password> <input_file> <output.qa>\n");
        printf("  ./qa_proto4 unlock <fidel> <password> <input.qa>   <restored_file>\n");
        return 1;
    }

    const char *mode = argv[1];
    const char *fidel = argv[2];
    const char *pass = argv[3];
    const char *in_path = argv[4];
    const char *out_path = argv[5];

    FILE *fin = fopen(in_path, "rb");
    if (!fin) { perror("Cannot open input file"); return 1; }

    fseek(fin, 0, SEEK_END);
    long fsize = ftell(fin);
    fseek(fin, 0, SEEK_SET);

    uint32_t fidel_seed = fidel_to_seed(fidel);
    uint8_t enc_key[32], mac_key[32];

    if (strcmp(mode, "lock") == 0) {
        uint8_t nonce[NONCE_LEN];
        arc4random_buf(nonce, NONCE_LEN); // Hardware-grade random nonce on macOS

        uint8_t *data = malloc((size_t)fsize);
        if (!data && fsize > 0) { fclose(fin); return 1; }
        if (fsize > 0) fread(data, 1, (size_t)fsize, fin);
        fclose(fin);

        derive_keys(fidel, pass, nonce, enc_key, mac_key);
        qa_chop_stream(data, (size_t)fsize, fidel_seed, enc_key);

        // Compute HMAC-SHA256 over [Nonce + Ciphertext]
        uint8_t tag[TAG_LEN];
        CCHmacContext hctx;
        CCHmacInit(&hctx, kCCHmacAlgSHA256, mac_key, 32);
        CCHmacUpdate(&hctx, nonce, NONCE_LEN);
        CCHmacUpdate(&hctx, data, (size_t)fsize);
        CCHmacFinal(&hctx, tag);

        FILE *fout = fopen(out_path, "wb");
        fwrite(nonce, 1, NONCE_LEN, fout);
        if (fsize > 0) fwrite(data, 1, (size_t)fsize, fout);
        fwrite(tag, 1, TAG_LEN, fout);
        fclose(fout);

        printf("LOCKED '%s' -> '%s' (%ld bytes + 48B security header/tag)\n", in_path, out_path, fsize);
        free(data);
    } else {
        if (fsize < NONCE_LEN + TAG_LEN) {
            printf("ERROR: File too small or corrupted.\n");
            fclose(fin);
            return 1;
        }
        size_t cipher_len = (size_t)fsize - NONCE_LEN - TAG_LEN;
        uint8_t nonce[NONCE_LEN], file_tag[TAG_LEN], calc_tag[TAG_LEN];
        uint8_t *data = malloc(cipher_len);

        fread(nonce, 1, NONCE_LEN, fin);
        if (cipher_len > 0) fread(data, 1, cipher_len, fin);
        fread(file_tag, 1, TAG_LEN, fin);
        fclose(fin);

        derive_keys(fidel, pass, nonce, enc_key, mac_key);

        // Verify HMAC BEFORE unlocking
        CCHmacContext hctx;
        CCHmacInit(&hctx, kCCHmacAlgSHA256, mac_key, 32);
        CCHmacUpdate(&hctx, nonce, NONCE_LEN);
        CCHmacUpdate(&hctx, data, cipher_len);
        CCHmacFinal(&hctx, calc_tag);

        if (!secure_compare(file_tag, calc_tag, TAG_LEN)) {
            printf("SECURITY ALERT: Wrong fidel, wrong password, or file was tampered with!\n");
            memset_s(enc_key, 32, 0, 32);
            memset_s(mac_key, 32, 0, 32);
            free(data);
            return 1;
        }

        qa_chop_stream(data, cipher_len, fidel_seed, enc_key);

        FILE *fout = fopen(out_path, "wb");
        if (cipher_len > 0) fwrite(data, 1, cipher_len, fout);
        fclose(fout);

        printf("UNLOCKED '%s' -> '%s' (%zu bytes verified authentic!)\n", in_path, out_path, cipher_len);
        free(data);
    }

    memset_s(enc_key, 32, 0, 32);
    memset_s(mac_key, 32, 0, 32);
    return 0;
}
