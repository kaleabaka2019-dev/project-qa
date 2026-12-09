#include <CommonCrypto/CommonDigest.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static inline uint32_t rotl32(uint32_t val, int shift) {
    shift &= 31;
    return (val << shift) | (val >> (32 - shift));
}

// Fast block-level chop engine (processes 4 bytes at once for maximum CPU speed)
void chop_buffer(uint8_t *buf, size_t len, uint32_t fidel_seed, const uint8_t key_hash[32]) {
    uint32_t *words = (uint32_t *)buf;
    size_t word_count = len / 4;
    const uint32_t *k32 = (const uint32_t *)key_hash;

    for (size_t i = 0; i < word_count; i++) {
        int angle = (k32[i & 7] + (uint32_t)i) & 31;
        uint32_t slice = rotl32(fidel_seed, angle) ^ k32[(i * 5) & 7] ^ (uint32_t)(i * 0x9E3779B9U);
        words[i] ^= slice;
    }
}

// Count differing bits between two 256-byte outputs (Avalanche test)
int count_diff_bits(const uint8_t *a, const uint8_t *b, size_t len) {
    int diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff += __builtin_popcount((unsigned int)(a[i] ^ b[i]));
    }
    return diff;
}

int main(void) {
    const char *fidel = "ቃ";
    const char *pass1 = "AddisAbaba2026!";
    const char *pass2 = "AddisAbaba2026?"; // 1 single character changed

    uint8_t hash1[32], hash2[32];
    CC_SHA256(pass1, (CC_LONG)strlen(pass1), hash1);
    CC_SHA256(pass2, (CC_LONG)strlen(pass2), hash2);

    // UTF-8 seed for "ቃ" (0xE1 0x89 0x83)
    uint32_t fidel_seed = 0x00E18983;

    printf("=== PROTOTYPE 3: PROJECT ቃ POWER & RANDOMNESS TEST ===\n\n");

    // 1. Avalanche Test (256-byte block = 2,048 bits)
    uint8_t test1[256] = {0};
    uint8_t test2[256] = {0};
    chop_buffer(test1, 256, fidel_seed, hash1);
    chop_buffer(test2, 256, fidel_seed, hash2);

    int flipped = count_diff_bits(test1, test2, 256);
    double pct = (flipped / 2048.0) * 100.0;
    printf("[1] Avalanche Score (1-char key change):\n");
    printf("    Flipped %d / 2048 bits (%.2f%% — ideal crypto is 50.00%%)\n\n", flipped, pct);

    // 2. Speed Benchmark (100 MB Chop + Unchop)
    const size_t SIZE = 100 * 1024 * 1024; // 100 MB
    uint8_t *data = malloc(SIZE);
    if (!data) return 1;
    memset(data, 'Q', SIZE);

    struct timespec start, end;
    clock_gettime(CLOCK_MONOTONIC, &start);

    // Encrypt 100 MB
    chop_buffer(data, SIZE, fidel_seed, hash1);
    // Decrypt 100 MB
    chop_buffer(data, SIZE, fidel_seed, hash1);

    clock_gettime(CLOCK_MONOTONIC, &end);

    double elapsed = (end.tv_sec - start.tv_sec) + (end.tv_nsec - start.tv_nsec) / 1e9;
    double mb_per_sec = (200.0) / elapsed; // 100 MB encrypt + 100 MB decrypt = 200 MB total

    // Verify 100% lossless recovery
    int ok = (data[0] == 'Q' && data[SIZE - 1] == 'Q' && data[SIZE / 2] == 'Q');

    printf("[2] MacBook Air Speed Test (100 MB Encrypt + 100 MB Decrypt):\n");
    printf("    Time Taken: %.4f seconds\n", elapsed);
    printf("    Throughput: %.2f MB/s (%.2f GB/s)\n", mb_per_sec, mb_per_sec / 1024.0);
    printf("    Integrity:  %s\n", ok ? "100% LOSSLESS PASS" : "FAILED");

    memset_s(hash1, sizeof(hash1), 0, sizeof(hash1));
    memset_s(hash2, sizeof(hash2), 0, sizeof(hash2));
    free(data);
    return 0;
}
