#define _GNU_SOURCE
#include "speedle.h"

#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static uint32_t sequence_id = 0;
static char hostname_buf[256];
static int hostname_ready = 0;

static const char b32[] = "abcdefghijklmnopqrstuvwxyz234567";

static void ensure_hostname(void) {
    if (!hostname_ready) {
        if (gethostname(hostname_buf, sizeof(hostname_buf)) != 0) {
            strcpy(hostname_buf, "localhost");
        }
        hostname_buf[sizeof(hostname_buf) - 1] = 0;
        hostname_ready = 1;
    }
}

void suid_new(char out[21]) {
    unsigned char raw[13];
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    uint64_t ts;
    uint32_t pid, seq;
    unsigned char buf[16];
    struct timespec now;

    clock_gettime(CLOCK_REALTIME, &now);
    ts = (uint64_t)now.tv_sec * 1000000000ull + (uint64_t)now.tv_nsec;
    pid = (uint32_t)getpid();
    seq = __sync_add_and_fetch(&sequence_id, 1);
    ensure_hostname();

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha1(), NULL);
    buf[0] = (unsigned char)(ts >> 56);
    buf[1] = (unsigned char)(ts >> 48);
    buf[2] = (unsigned char)(ts >> 40);
    buf[3] = (unsigned char)(ts >> 32);
    buf[4] = (unsigned char)(ts >> 24);
    buf[5] = (unsigned char)(ts >> 16);
    buf[6] = (unsigned char)(ts >> 8);
    buf[7] = (unsigned char)ts;
    EVP_DigestUpdate(ctx, buf, 8);
    EVP_DigestUpdate(ctx, hostname_buf, strlen(hostname_buf));
    buf[0] = (unsigned char)(pid >> 24);
    buf[1] = (unsigned char)(pid >> 16);
    buf[2] = (unsigned char)(pid >> 8);
    buf[3] = (unsigned char)pid;
    EVP_DigestUpdate(ctx, buf, 4);
    buf[0] = (unsigned char)(seq >> 24);
    buf[1] = (unsigned char)(seq >> 16);
    buf[2] = (unsigned char)(seq >> 8);
    buf[3] = (unsigned char)seq;
    EVP_DigestUpdate(ctx, buf, 4);
    EVP_DigestFinal_ex(ctx, digest, &digest_len);
    EVP_MD_CTX_free(ctx);
    memcpy(raw, digest, 13);

    /* RFC 4648 base32 of 13 bytes is 24 chars; keep first 20, lowercase. */
    int bits = 0, value = 0, oi = 0;
    for (int i = 0; i < 13 && oi < 20; i++) {
        value = (value << 8) | raw[i];
        bits += 8;
        while (bits >= 5 && oi < 20) {
            out[oi++] = b32[(value >> (bits - 5)) & 31];
            bits -= 5;
        }
    }
    while (oi < 20) {
        if (bits > 0) {
            out[oi++] = b32[(value << (5 - bits)) & 31];
            bits = 0;
        } else {
            out[oi++] = 'a';
        }
    }
    out[20] = 0;
}
