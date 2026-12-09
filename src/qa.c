#include <CommonCrypto/CommonCrypto.h>
#include <CommonCrypto/CommonHMAC.h>
#include <compression.h>
#include <readpassphrase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NONCE_LEN 16
#define META_LEN  8
#define TAG_LEN   32

static inline uint32_t rotl32(uint32_t val, int shift) {
    shift &= 31;
    return (val << shift) | (val >> (32 - shift));
}

uint32_t fidel_to_seed(const char *fidel) {
    uint32_t seed = 0;
    size_t len = strlen(fidel);
    for (size_t i = 0; i < len && i < 4; i++) seed = (seed << 8) | (uint8_t)fidel[i];
    return seed;
}

void derive_keys(const char *fidel, const char *pass, const uint8_t nonce[NONCE_LEN],
                 uint8_t enc_key[32], uint8_t mac_key[32]) {
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    CC_SHA256_Update(&ctx, "QA_ENC:", 7);
    CC_SHA256_Update(&ctx, nonce, NONCE_LEN);
    CC_SHA256_Update(&ctx, fidel, (CC_LONG)strlen(fidel));
    CC_SHA256_Update(&ctx, pass, (CC_LONG)strlen(pass));
    CC_SHA256_Final(enc_key, &ctx);

    CC_SHA256_Init(&ctx);
    CC_SHA256_Update(&ctx, "QA_MAC:", 7);
    CC_SHA256_Update(&ctx, nonce, NONCE_LEN);
    CC_SHA256_Update(&ctx, fidel, (CC_LONG)strlen(fidel));
    CC_SHA256_Update(&ctx, pass, (CC_LONG)strlen(pass));
    CC_SHA256_Final(mac_key, &ctx);
}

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

void byte_to_fidel_utf8(uint8_t b, uint8_t out[3]) {
    static const uint16_t blocks[32] = {
        0x1200, 0x1208, 0x1210, 0x1218, 0x1220, 0x1228, 0x1230, 0x1238,
        0x1240, 0x1260, 0x1268, 0x1270, 0x1278, 0x1290, 0x1298, 0x12A0,
        0x12A8, 0x12B0, 0x12D0, 0x12E0, 0x12E8, 0x12F0, 0x12F8, 0x1300,
        0x1308, 0x1320, 0x1328, 0x1330, 0x1338, 0x1340, 0x1348, 0x1350
    };
    uint16_t cp = blocks[b >> 3] + (b & 7);
    out[0] = (uint8_t)(0xE0 | ((cp >> 12) & 0x0F));
    out[1] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
    out[2] = (uint8_t)(0x80 | (cp & 0x3F));
}

int fidel_utf8_to_byte(const uint8_t in[3], uint8_t *out_byte) {
    static const uint16_t blocks[32] = {
        0x1200, 0x1208, 0x1210, 0x1218, 0x1220, 0x1228, 0x1230, 0x1238,
        0x1240, 0x1260, 0x1268, 0x1270, 0x1278, 0x1290, 0x1298, 0x12A0,
        0x12A8, 0x12B0, 0x12D0, 0x12E0, 0x12E8, 0x12F0, 0x12F8, 0x1300,
        0x1308, 0x1320, 0x1328, 0x1330, 0x1338, 0x1340, 0x1348, 0x1350
    };
    if ((in[0] & 0xF0) != 0xE0 || (in[1] & 0xC0) != 0x80 || (in[2] & 0xC0) != 0x80) return 0;
    uint16_t cp = (uint16_t)(((in[0] & 0x0F) << 12) | ((in[1] & 0x3F) << 6) | (in[2] & 0x3F));
    uint16_t base = cp & ~7;
    for (int i = 0; i < 32; i++) {
        if (blocks[i] == base) { *out_byte = (uint8_t)((i << 3) | (cp & 7)); return 1; }
    }
    return 0;
}

int secure_compare(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) diff |= (a[i] ^ b[i]);
    return diff == 0;
}

void secure_shred(const char *path) {
    FILE *f = fopen(path, "r+b");
    if (!f) return;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz > 0) {
        uint8_t *wipe = malloc((size_t)sz);
        if (wipe) {
            arc4random_buf(wipe, (size_t)sz);
            fseek(f, 0, SEEK_SET); fwrite(wipe, 1, (size_t)sz, f); fflush(f);
            memset_s(wipe, (size_t)sz, 0, (size_t)sz);
            fseek(f, 0, SEEK_SET); fwrite(wipe, 1, (size_t)sz, f); fflush(f);
            free(wipe);
        }
    }
    fclose(f);
    unlink(path);
}

int run_osascript(const char *cmd, char *out, size_t out_sz) {
    FILE *fp = popen(cmd, "r");
    if (!fp) return 0;
    if (!fgets(out, (int)out_sz, fp)) { pclose(fp); return 0; }
    out[strcspn(out, "\n")] = '\0';
    return pclose(fp) == 0 && strlen(out) > 0;
}

void notify_mac(const char *msg) {
    char cmd[1024];
    snprintf(cmd, sizeof(cmd),
             "osascript -e 'display dialog %c%s%c with title %cProject ቃ v1.2%c buttons {%cOK%c} default button 1' >/dev/null 2>&1",
             34, msg, 34, 34, 34, 34, 34);
    system(cmd);
}

void copy_to_clipboard(const char *text) {
    FILE *pb = popen("pbcopy", "w");
    if (pb) { fputs(text, pb); pclose(pb); }
}

int quick_message(const char *fidel, const char *pass, const char *input, int is_gui) {
    size_t in_len = strlen(input);
    uint32_t fidel_seed = fidel_to_seed(fidel);
    uint8_t enc_key[32], mac_key[32];
    int is_locked = (in_len >= (NONCE_LEN + TAG_LEN) * 3 && (in_len % 3) == 0 && (uint8_t)input[0] == 0xE1);

    if (!is_locked) {
        size_t total_raw = NONCE_LEN + in_len + TAG_LEN;
        uint8_t *raw = malloc(total_raw);
        char *fidel_out = malloc(total_raw * 3 + 1);
        if (!raw || !fidel_out) return 1;

        arc4random_buf(raw, NONCE_LEN);
        memcpy(raw + NONCE_LEN, input, in_len);
        derive_keys(fidel, pass, raw, enc_key, mac_key);
        qa_chop_stream(raw + NONCE_LEN, in_len, fidel_seed, enc_key);

        CCHmacContext hctx;
        CCHmacInit(&hctx, kCCHmacAlgSHA256, mac_key, 32);
        CCHmacUpdate(&hctx, raw, NONCE_LEN + in_len);
        CCHmacFinal(&hctx, raw + NONCE_LEN + in_len);

        for (size_t i = 0; i < total_raw; i++) byte_to_fidel_utf8(raw[i], (uint8_t *)&fidel_out[i * 3]);
        fidel_out[total_raw * 3] = '\0';

        copy_to_clipboard(fidel_out);
        if (is_gui) notify_mac("Encrypted Amharic message copied to your Clipboard!");
        else printf("\nLocked Fidel Message (Copied to Clipboard!):\n%s\n", fidel_out);

        memset_s(raw, total_raw, 0, total_raw);
        memset_s(fidel_out, total_raw * 3 + 1, 0, total_raw * 3 + 1);
        free(raw); free(fidel_out);
    } else {
        size_t total_raw = in_len / 3;
        size_t cipher_len = total_raw - NONCE_LEN - TAG_LEN;
        uint8_t *raw = malloc(total_raw);
        char *plain = malloc(cipher_len + 1);
        if (!raw || !plain) return 1;

        for (size_t i = 0; i < total_raw; i++) {
            if (!fidel_utf8_to_byte((const uint8_t *)&input[i * 3], &raw[i])) {
                if (is_gui) notify_mac("Error: Invalid fidel symbol in pasted message.");
                else printf("ERROR: Invalid fidel character.\n");
                free(raw); free(plain); return 1;
            }
        }

        derive_keys(fidel, pass, raw, enc_key, mac_key);
        uint8_t calc_tag[TAG_LEN];
        CCHmacContext hctx;
        CCHmacInit(&hctx, kCCHmacAlgSHA256, mac_key, 32);
        CCHmacUpdate(&hctx, raw, NONCE_LEN + cipher_len);
        CCHmacFinal(&hctx, calc_tag);

        if (!secure_compare(raw + NONCE_LEN + cipher_len, calc_tag, TAG_LEN)) {
            if (is_gui) notify_mac("Security Alert: Wrong fidel, wrong password, or tampered message!");
            else printf("SECURITY ALERT: Wrong fidel, wrong password, or tampered message!\n");
            memset_s(raw, total_raw, 0, total_raw);
            free(raw); free(plain); return 1;
        }

        qa_chop_stream(raw + NONCE_LEN, cipher_len, fidel_seed, enc_key);
        memcpy(plain, raw + NONCE_LEN, cipher_len);
        plain[cipher_len] = '\0';

        copy_to_clipboard(plain);
        if (is_gui) {
            char buf[512];
            snprintf(buf, sizeof(buf), "Unlocked (copied to Clipboard): %s", plain);
            notify_mac(buf);
        } else {
            printf("\nUnlocked Message (Copied to Clipboard!):\n%s\n", plain);
        }

        memset_s(raw, total_raw, 0, total_raw);
        memset_s(plain, cipher_len + 1, 0, cipher_len + 1);
        free(raw); free(plain);
    }

    memset_s(enc_key, 32, 0, 32);
    memset_s(mac_key, 32, 0, 32);
    return 0;
}

int process_vault(const char *mode, const char *fidel, const char *pass, const char *in_path, int is_gui) {
    FILE *fin = fopen(in_path, "rb");
    if (!fin) {
        if (is_gui) notify_mac("Error: Could not open selected file.");
        else perror("File error");
        return 1;
    }
    fseek(fin, 0, SEEK_END);
    long fsize = ftell(fin);
    fseek(fin, 0, SEEK_SET);

    uint32_t fidel_seed = fidel_to_seed(fidel);
    uint8_t enc_key[32], mac_key[32];

    if (strcmp(mode, "lock") == 0) {
        char out_path[512];
        snprintf(out_path, sizeof(out_path), "%s.qa", in_path);

        size_t orig_len = (size_t)fsize;
        uint8_t *plain = malloc(orig_len > 0 ? orig_len : 1);
        if (!plain) { fclose(fin); return 1; }
        if (orig_len > 0) fread(plain, 1, orig_len, fin);
        fclose(fin);

        uint8_t *comp = malloc(orig_len + 64);
        size_t payload_len = orig_len;
        const uint8_t *payload_ptr = plain;

        if (comp && orig_len > 32) {
            size_t c_sz = compression_encode_buffer(comp, orig_len, plain, orig_len, NULL, COMPRESSION_LZFSE);
            if (c_sz > 0 && c_sz < orig_len) {
                payload_len = c_sz;
                payload_ptr = comp;
            }
        }

        size_t total_raw = NONCE_LEN + META_LEN + payload_len + TAG_LEN;
        uint8_t *raw = malloc(total_raw);
        if (!raw) { free(plain); free(comp); return 1; }

        arc4random_buf(raw, NONCE_LEN);
        uint64_t orig_u64 = (uint64_t)orig_len;
        memcpy(raw + NONCE_LEN, &orig_u64, META_LEN);
        if (payload_len > 0) memcpy(raw + NONCE_LEN + META_LEN, payload_ptr, payload_len);

        derive_keys(fidel, pass, raw, enc_key, mac_key);
        qa_chop_stream(raw + NONCE_LEN, META_LEN + payload_len, fidel_seed, enc_key);


CCHmacContext hctx;
CCHmacInit(&hctx, kCCHmacAlgSHA256, mac_key, 32);
CCHmacUpdate(&hctx, raw, NONCE_LEN + META_LEN + payload_len);
CCHmacFinal(&hctx, raw + NONCE_LEN + META_LEN + payload_len);
FILE *fout = fopen(out_path, "wb");
uint8_t utf8_char[3];
for (size_t i = 0; i < total_raw; i++) { byte_to_fidel_utf8(raw[i], utf8_char); fwrite(utf8_char, 1, 3, fout); }
fclose(fout);
secure_shred(in_path);
if (is_gui) {
char msg[256];
snprintf(msg, sizeof(msg), "Compressed (%zuB -> %zuB), locked into .qa fidels & shredded!", orig_len, payload_len);
notify_mac(msg);
} else {
printf("COMPRESSED (%zuB -> %zuB) & LOCKED -> '%s' (%zu fidels)\n", orig_len, payload_len, out_path, total_raw);
}
if (orig_len > 0) memset_s(plain, orig_len, 0, orig_len);
if (comp) memset_s(comp, orig_len + 64, 0, orig_len + 64);
memset_s(raw, total_raw, 0, total_raw);
free(plain); free(comp); free(raw);
} else {
size_t in_len = strlen(in_path);
if (in_len < 4 || strcmp(in_path + in_len - 3, ".qa") != 0) {
if (is_gui) notify_mac("Error: Selected file must end with .qa");
else printf("ERROR: File must end with .qa\n");
fclose(fin); return 1;
}
char out_path[512];
snprintf(out_path, sizeof(out_path), "%.*s", (int)(in_len - 3), in_path);
if (fsize < (NONCE_LEN + META_LEN + TAG_LEN) * 3 || (fsize % 3) != 0) {
if (is_gui) notify_mac("Error: Corrupted .qa file.");
else printf("ERROR: Corrupted .qa file.\n");
fclose(fin); return 1;
}
size_t total_raw = (size_t)fsize / 3;
size_t enc_body_len = total_raw - NONCE_LEN - TAG_LEN;
uint8_t *fidel_buf = malloc((size_t)fsize);
uint8_t *raw = malloc(total_raw);
fread(fidel_buf, 1, (size_t)fsize, fin);
fclose(fin);
for (size_t i = 0; i < total_raw; i++) {
if (!fidel_utf8_to_byte(fidel_buf + (i * 3), &raw[i])) {
if (is_gui) notify_mac("Error: Invalid fidel symbol found.");
else printf("ERROR: Invalid fidel character at %zu.\n", i);
free(fidel_buf); free(raw); return 1;
}
}
free(fidel_buf);
derive_keys(fidel, pass, raw, enc_key, mac_key);
uint8_t calc_tag[TAG_LEN];
CCHmacContext hctx;
CCHmacInit(&hctx, kCCHmacAlgSHA256, mac_key, 32);
CCHmacUpdate(&hctx, raw, NONCE_LEN + enc_body_len);
CCHmacFinal(&hctx, calc_tag);
if (!secure_compare(raw + NONCE_LEN + enc_body_len, calc_tag, TAG_LEN)) {
if (is_gui) notify_mac("Security Alert: Wrong fidel, wrong password, or .qa file tampered with!");
else printf("SECURITY ALERT: Wrong fidel, wrong password, or .qa file tampered with!\n");
memset_s(raw, total_raw, 0, total_raw);
free(raw); return 1;
}
qa_chop_stream(raw + NONCE_LEN, enc_body_len, fidel_seed, enc_key);
uint64_t orig_u64 = 0;
memcpy(&orig_u64, raw + NONCE_LEN, META_LEN);
size_t orig_len = (size_t)orig_u64;
size_t payload_len = enc_body_len - META_LEN;
const uint8_t *payload_ptr = raw + NONCE_LEN + META_LEN;
FILE *fout = fopen(out_path, "wb");
if (orig_len > payload_len && orig_len > 0) {
uint8_t *restored = malloc(orig_len);
if (restored) {
size_t d_sz = compression_decode_buffer(restored, orig_len, payload_ptr, payload_len, NULL, COMPRESSION_LZFSE);
if (d_sz == orig_len) fwrite(restored, 1, orig_len, fout);
memset_s(restored, orig_len, 0, orig_len);
free(restored);
}
} else if (payload_len > 0) {
fwrite(payload_ptr, 1, payload_len, fout);
}
fclose(fout);
if (is_gui) notify_mac("Authenticity verified & decompressed! Original file restored.");
else printf("UNLOCKED & DECOMPRESSED -> '%s' (%zu bytes restored!)\n", out_path, orig_len);
memset_s(raw, total_raw, 0, total_raw);
free(raw);
}
memset_s(enc_key, 32, 0, 32);
memset_s(mac_key, 32, 0, 32);
return 0;
}
int main(int argc, char *argv[]) {
if (argc == 2 && strcmp(argv[1], "gui") == 0) {
char choice[32], fidel[32], pass[128], cmd[512];
snprintf(cmd, sizeof(cmd),
"osascript -e 'button returned of (display dialog %cPROJECT ቃ v1.2 — Choose Mode:%c buttons {%cQuick Msg%c, %cUnlock (.qa)%c, %cLock File%c} default button 1)' 2>/dev/null",
34, 34, 34, 34, 34, 34, 34, 34);
if (!run_osascript(cmd, choice, sizeof(choice))) return 0;
if (strstr(choice, "Msg") != NULL) {
char msg_buf[1024];
snprintf(cmd, sizeof(cmd),
"osascript -e 'text returned of (display dialog %cEnter plain text to LOCK or Amharic fidels to UNLOCK:%c default answer %c%c)' 2>/dev/null",
34, 34, 34, 34);
if (!run_osascript(cmd, msg_buf, sizeof(msg_buf))) return 0;
snprintf(cmd, sizeof(cmd),
"osascript -e 'text returned of (display dialog %cEnter Base Amharic Fidel:%c default answer %cቃ%c)' 2>/dev/null",
34, 34, 34, 34);
if (!run_osascript(cmd, fidel, sizeof(fidel))) return 0;
snprintf(cmd, sizeof(cmd),
"osascript -e 'text returned of (display dialog %cEnter secret password:%c default answer %c%c with hidden answer)' 2>/dev/null",
34, 34, 34, 34);
if (!run_osascript(cmd, pass, sizeof(pass))) return 0;
int res = quick_message(fidel, pass, msg_buf, 1);
memset_s(pass, sizeof(pass), 0, sizeof(pass));
memset_s(msg_buf, sizeof(msg_buf), 0, sizeof(msg_buf));
return res;
}
char file_path[512];
const char *mode = (strstr(choice, "Lock") != NULL) ? "lock" : "unlock";
if (!run_osascript("osascript -e 'POSIX path of (choose file)' 2>/dev/null", file_path, sizeof(file_path))) return 0;
snprintf(cmd, sizeof(cmd),
"osascript -e 'text returned of (display dialog %cEnter Base Amharic Fidel:%c default answer %cቃ%c)' 2>/dev/null",
34, 34, 34, 34);
if (!run_osascript(cmd, fidel, sizeof(fidel))) return 0;
snprintf(cmd, sizeof(cmd),
"osascript -e 'text returned of (display dialog %cEnter secret password:%c default answer %c%c with hidden answer)' 2>/dev/null",
34, 34, 34, 34);
if (!run_osascript(cmd, pass, sizeof(pass))) return 0;
int res = process_vault(mode, fidel, pass, file_path, 1);
memset_s(pass, sizeof(pass), 0, sizeof(pass));
return res;
}
if (argc == 3 && strcmp(argv[1], "msg") == 0) {
char pass[128], msg_buf[1024];
if (!readpassphrase("Enter secret password (hidden): ", pass, sizeof(pass), RPP_ECHO_OFF)) return 1;
printf("Enter plain text to LOCK or Amharic fidels to UNLOCK: ");
if (!fgets(msg_buf, sizeof(msg_buf), stdin)) return 1;
msg_buf[strcspn(msg_buf, "\n")] = '\0';
int res = quick_message(argv[2], pass, msg_buf, 0);
memset_s(pass, sizeof(pass), 0, sizeof(pass));
memset_s(msg_buf, sizeof(msg_buf), 0, sizeof(msg_buf));
return res;
}
if (argc != 4 || (strcmp(argv[1], "lock") != 0 && strcmp(argv[1], "unlock") != 0)) {
printf("PROJECT ቃ (v1.2) — Compressed Zero-Trace Fidel Vault\n");
printf("Usage:\n");
printf("  qa gui                      -> Native macOS pop-up (Quick Msg / Lock / Unlock)\n");
printf("  qa msg               -> Instant text lock/unlock + clipboard copy\n");
printf("  qa lock        -> LZFSE compress + lock into .qa & shred\n");
printf("  qa unlock  <file.qa> -> Verify HMAC + decompress & restore file\n");
return 1;
}
char pass[128];
if (!readpassphrase("Enter secret password (hidden): ", pass, sizeof(pass), RPP_ECHO_OFF)) return 1;
int res = process_vault(argv[1], argv[2], pass, argv[3], 0);
memset_s(pass, sizeof(pass), 0, sizeof(pass));
return res;
}
