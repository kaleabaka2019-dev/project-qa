#include <CommonCrypto/CommonDigest.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

// Rotate 32 bits left
static uint32_t rotl32(uint32_t val, int shift) {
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

// Derive a unique 8-bit chop slice for position 'pos' using Fidel + Password
uint8_t get_chop_byte(uint32_t fidel_seed, const uint8_t key_hash[32], size_t pos) {
    // 1. Pick a dynamic angle from the SHA-256 key hash + character position
    int angle = (key_hash[pos % 32] + pos) % 32;
    // 2. Chop the Amharic fidel bits at that exact angle
    uint32_t chopped_fidel = rotl32(fidel_seed, angle);
    // 3. Fold 32 bits down to 8 bits (1 byte) and mix with key stream
    uint8_t slice = (uint8_t)((chopped_fidel ^ (chopped_fidel >> 8) ^ (chopped_fidel >> 16)) & 0xFF);
    return slice ^ key_hash[(pos * 7) % 32];
}

int main(void) {
    char fidel[16];
    char password[128];
    char message[256];
    uint8_t key_hash[CC_SHA256_DIGEST_LENGTH];
    uint8_t encrypted[256];
    char decrypted[256];

    printf("=== PROTOTYPE 2: KEYED & COMPRESSED FIDEL ENGINE ===\n");

    printf("1. Enter your base Amharic Fidel (e.g., ቃ): ");
    if (!fgets(fidel, sizeof(fidel), stdin)) return 1;
    fidel[strcspn(fidel, "\n")] = '\0';

    printf("2. Enter your secret password: ");
    if (!fgets(password, sizeof(password), stdin)) return 1;
    password[strcspn(password, "\n")] = '\0';

    printf("3. Enter secret message to chop: ");
    if (!fgets(message, sizeof(message), stdin)) return 1;
    size_t msg_len = strcspn(message, "\n");
    message[msg_len] = '\0';

    // Combine Fidel + Password into a 256-bit master key via Apple CommonCrypto
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    CC_SHA256_Update(&ctx, fidel, (CC_LONG)strlen(fidel));
    CC_SHA256_Update(&ctx, password, (CC_LONG)strlen(password));
    CC_SHA256_Final(key_hash, &ctx);

    uint32_t fidel_seed = fidel_to_seed(fidel);

    // Encrypt (1 byte per character -> 50% smaller than Prototype 1)
    printf("\nChopped Output (%zu bytes): ", msg_len);
    for (size_t i = 0; i < msg_len; i++) {
        uint8_t chop = get_chop_byte(fidel_seed, key_hash, i);
        encrypted[i] = (uint8_t)message[i] ^ chop;
        printf("%02X", encrypted[i]);
    }
    printf("\n");

    // Decrypt (Reconstruct original text)
    for (size_t i = 0; i < msg_len; i++) {
        uint8_t chop = get_chop_byte(fidel_seed, key_hash, i);
        decrypted[i] = (char)(encrypted[i] ^ chop);
    }
    decrypted[msg_len] = '\0';

    printf("Unchopped Back:            %s\n", decrypted);

    // Wipe sensitive memory cleanly
    memset_s(password, sizeof(password), 0, sizeof(password));
    memset_s(key_hash, sizeof(key_hash), 0, sizeof(key_hash));
    return 0;
}
