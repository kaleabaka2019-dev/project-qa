#include <stdint.h>
#include <stdio.h>
#include <string.h>

// Base seed: Amharic Fidel "ቃ" (Unicode U+1243)
#define BASE_FIDEL 0x1243

// Rotate 16 bits left
static uint16_t rotl16(uint16_t val, int shift) {
    shift &= 15;
    return (uint16_t)((val << shift) | (val >> (16 - shift)));
}

// Chop "ቃ" uniquely based on letter, position, and secret key
uint16_t chop_char(uint8_t ch, size_t pos, uint16_t key) {
    int angle = (key + pos) % 16;
    uint16_t qa_slice = rotl16(BASE_FIDEL, angle);
    return qa_slice ^ (uint16_t)(ch + (pos * 7) + key);
}

// Unchop the slice back into the original English character
uint8_t unchop_char(uint16_t slice, size_t pos, uint16_t key) {
    int angle = (key + pos) % 16;
    uint16_t qa_slice = rotl16(BASE_FIDEL, angle);
    return (uint8_t)((slice ^ qa_slice) - (pos * 7) - key);
}

int main(void) {
    const char *message = "HELLO ETHIOPIA";
    uint16_t secret_key = 4219;
    size_t len = strlen(message);
    uint16_t encrypted[128];
    char decrypted[128];

    printf("=== PROTOTYPE 1: PROJECT ቃ ===\n");
    printf("Base Seed: ቃ (0x%04X) | Key: %u\n", BASE_FIDEL, secret_key);
    printf("Original:  %s\n\n", message);

    // 1. Encrypt (Chop ቃ)
    printf("Chopped Output: ");
    for (size_t i = 0; i < len; i++) {
        encrypted[i] = chop_char((uint8_t)message[i], i, secret_key);
        printf("%04X ", encrypted[i]);
    }
    printf("\n");

    // 2. Decrypt (Reconstruct English text)
    for (size_t i = 0; i < len; i++) {
        decrypted[i] = (char)unchop_char(encrypted[i], i, secret_key);
    }
    decrypted[len] = '\0';

    printf("Unchopped Back: %s\n", decrypted);
    return 0;
}
