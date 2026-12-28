#include <ctype.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint64_t STEP_MULT = UINT64_C(6364136223846793005);

static const uint32_t K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
} sha256_ctx;

static uint32_t ror32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(sha256_ctx *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(sha256_ctx *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
}

static void sha256_update(sha256_ctx *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void sha256_final(sha256_ctx *ctx, uint8_t hash[32]) {
    size_t i = ctx->datalen;
    ctx->data[i++] = 0x80;
    if (i > 56) {
        while (i < 64) ctx->data[i++] = 0x00;
        sha256_transform(ctx, ctx->data);
        i = 0;
    }
    while (i < 56) ctx->data[i++] = 0x00;
    ctx->bitlen += (uint64_t)ctx->datalen * 8u;
    for (int j = 0; j < 8; ++j) {
        ctx->data[63 - j] = (uint8_t)(ctx->bitlen >> (j * 8));
    }
    sha256_transform(ctx, ctx->data);
    for (int j = 0; j < 8; ++j) {
        hash[j * 4]     = (uint8_t)(ctx->state[j] >> 24);
        hash[j * 4 + 1] = (uint8_t)(ctx->state[j] >> 16);
        hash[j * 4 + 2] = (uint8_t)(ctx->state[j] >> 8);
        hash[j * 4 + 3] = (uint8_t)(ctx->state[j]);
    }
}

static const char *WORDS[21] = {
    "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
    "ten", "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen",
    "seventeen", "eighteen", "nineteen", "twenty"
};

static int parse_operand(const char *tok, int64_t *out) {
    char buf[64];
    size_t n = strlen(tok);
    if (n == 0 || n >= sizeof(buf)) return -1;
    for (size_t i = 0; i < n; ++i) {
        buf[i] = (char)tolower((unsigned char)tok[i]);
    }
    buf[n] = '\0';

    for (int i = 0; i <= 20; ++i) {
        if (strcmp(buf, WORDS[i]) == 0) {
            *out = (int64_t)i;
            return 0;
        }
    }

    char *end = NULL;
    long long v = 0;
    if (n > 2 && buf[0] == '0' && buf[1] == 'x') {
        v = strtoll(buf + 2, &end, 16);
    } else if (n > 2 && buf[0] == '0' && buf[1] == 'b') {
        v = strtoll(buf + 2, &end, 2);
    } else if (n > 2 && buf[0] == '0' && buf[1] == 'o') {
        v = strtoll(buf + 2, &end, 8);
    } else {
        v = strtoll(buf, &end, 10);
    }
    if (end == NULL || *end != '\0') return -1;
    *out = (int64_t)v;
    return 0;
}

static int eval_expr(const char *expr, int64_t *out) {
    size_t len = strlen(expr);
    char *copy = (char *)malloc(len + 1);
    if (!copy) return -1;
    memcpy(copy, expr, len + 1);

    char *tok = strtok(copy, " \t\r\n");
    if (!tok) {
        free(copy);
        return -1;
    }

    int64_t acc = 0;
    if (parse_operand(tok, &acc) != 0) {
        free(copy);
        return -1;
    }

    int flip_next_minus = 0;
    for (;;) {
        char *op = strtok(NULL, " \t\r\n");
        if (!op) break;
        char *rhs_tok = strtok(NULL, " \t\r\n");
        if (!rhs_tok) {
            free(copy);
            return -1;
        }
        int64_t rhs = 0;
        if (parse_operand(rhs_tok, &rhs) != 0) {
            free(copy);
            return -1;
        }
        if (strcmp(op, "plus") == 0) {
            acc = acc + rhs;
        } else if (strcmp(op, "minus") == 0) {
            if (flip_next_minus) {
                acc = rhs - acc;
                flip_next_minus = 0;
            } else {
                acc = acc - rhs;
            }
        } else if (strcmp(op, "times") == 0) {
            acc = acc * rhs;
            flip_next_minus = 1;
        } else {
            free(copy);
            return -1;
        }
    }

    free(copy);
    *out = acc;
    return 0;
}

static uint64_t derive_offset(int count, const char **parts) {
    sha256_ctx ctx;
    uint8_t digest[32];
    sha256_init(&ctx);
    for (int i = 0; i < count; ++i) {
        sha256_update(&ctx, (const uint8_t *)parts[i], strlen(parts[i]));
    }
    sha256_final(&ctx, digest);

    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v = (v << 8) | (uint64_t)digest[i];
    }
    return v | UINT64_C(1);
}

static uint64_t next_state(uint64_t state, uint64_t offset, uint16_t *out) {
    uint64_t s = state * STEP_MULT + offset;
    *out = (uint16_t)(s >> 48);
    return s;
}

static int parse_u64(const char *s, uint64_t *out) {
    if (!s || !*s) return -1;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 0);
    if (end == NULL || *end != '\0') return -1;
    *out = (uint64_t)v;
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <eval|derive|step> ...\n", argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "eval") == 0) {
        if (argc != 3) {
            fprintf(stderr, "usage: %s eval \"<expr>\"\n", argv[0]);
            return 1;
        }
        int64_t res = 0;
        if (eval_expr(argv[2], &res) != 0) {
            fprintf(stderr, "invalid input\n");
            return 1;
        }
        printf("%" PRId64 "\n", res);
        return 0;
    }

    if (strcmp(argv[1], "derive") == 0) {
        if (argc < 3) {
            fprintf(stderr, "usage: %s derive <tok>...\n", argv[0]);
            return 1;
        }
        uint64_t off = derive_offset(argc - 2, (const char **)&argv[2]);
        printf("%" PRIu64 "\n", off);
        return 0;
    }

    if (strcmp(argv[1], "step") == 0) {
        if (argc != 4) {
            fprintf(stderr, "usage: %s step <state> <offset>\n", argv[0]);
            return 1;
        }
        uint64_t state = 0, off = 0;
        if (parse_u64(argv[2], &state) != 0 || parse_u64(argv[3], &off) != 0) {
            fprintf(stderr, "invalid input\n");
            return 1;
        }
        uint16_t out = 0;
        uint64_t nxt = next_state(state, off, &out);
        printf("%" PRIu64 " %u\n", nxt, (unsigned)out);
        return 0;
    }

    fprintf(stderr, "unknown command\n");
    return 1;
}
