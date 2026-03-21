#pragma once

#ifndef SECURE_CHANNEL_H
#define SECURE_CHANNEL_H

#ifndef SECURE_CHANNEL_NONCE_SIZE
#define SECURE_CHANNEL_NONCE_SIZE 16
#endif

#ifndef SECURE_CHANNEL_TAG_SIZE
#define SECURE_CHANNEL_TAG_SIZE 32
#endif

#define SECURE_CHANNEL_MAGIC   0x53454352u
#define SECURE_CHANNEL_VERSION 0x01u
#define SECURE_CHANNEL_TYPE_REQUEST  0x01u
#define SECURE_CHANNEL_TYPE_RESPONSE 0x02u

#ifndef RTL_NUMBER_OF
#define RTL_NUMBER_OF(arr) (sizeof(arr) / sizeof((arr)[0]))
#endif

#pragma pack(push, 1)
typedef struct _SECURE_CHANNEL_HEADER {
    ULONG Magic;
    UCHAR Version;
    UCHAR MessageType;
    USHORT Reserved;
    ULONG Sequence;
    ULONG PlaintextLength;
    UCHAR Nonce[SECURE_CHANNEL_NONCE_SIZE];
    UCHAR Tag[SECURE_CHANNEL_TAG_SIZE];
} SECURE_CHANNEL_HEADER, *PSECURE_CHANNEL_HEADER;
#pragma pack(pop)

typedef struct _SC_SHA256_CTX {
    ULONG State[8];
    ULONGLONG BitCount;
    UCHAR Buffer[64];
} SC_SHA256_CTX, *PSC_SHA256_CTX;

static const UCHAR g_SecureChannelKey[32] = {
    0x77, 0x73, 0x6B, 0x5F, 0x72, 0x6D, 0x61, 0x2D,
    0x74, 0x72, 0x61, 0x6E, 0x73, 0x70, 0x6F, 0x72,
    0x74, 0x2D, 0x6B, 0x65, 0x79, 0x2D, 0x32, 0x35,
    0x36, 0x2D, 0x76, 0x31, 0x21, 0x5E, 0x3F, 0x2A
};

static ULONG ScRoTr32(ULONG value, ULONG bits)
{
    return (value >> bits) | (value << (32 - bits));
}

static ULONG ScLoadBe32(const UCHAR* data)
{
    return ((ULONG)data[0] << 24) |
           ((ULONG)data[1] << 16) |
           ((ULONG)data[2] << 8) |
           (ULONG)data[3];
}

static VOID ScStoreBe32(UCHAR* data, ULONG value)
{
    data[0] = (UCHAR)(value >> 24);
    data[1] = (UCHAR)(value >> 16);
    data[2] = (UCHAR)(value >> 8);
    data[3] = (UCHAR)value;
}

static VOID ScStoreBe64(UCHAR* data, ULONGLONG value)
{
    data[0] = (UCHAR)(value >> 56);
    data[1] = (UCHAR)(value >> 48);
    data[2] = (UCHAR)(value >> 40);
    data[3] = (UCHAR)(value >> 32);
    data[4] = (UCHAR)(value >> 24);
    data[5] = (UCHAR)(value >> 16);
    data[6] = (UCHAR)(value >> 8);
    data[7] = (UCHAR)value;
}

static VOID ScSha256Transform(PSC_SHA256_CTX ctx, const UCHAR block[64])
{
    static const ULONG K[64] = {
        0x428a2f98UL, 0x71374491UL, 0xb5c0fbcfUL, 0xe9b5dba5UL,
        0x3956c25bUL, 0x59f111f1UL, 0x923f82a4UL, 0xab1c5ed5UL,
        0xd807aa98UL, 0x12835b01UL, 0x243185beUL, 0x550c7dc3UL,
        0x72be5d74UL, 0x80deb1feUL, 0x9bdc06a7UL, 0xc19bf174UL,
        0xe49b69c1UL, 0xefbe4786UL, 0x0fc19dc6UL, 0x240ca1ccUL,
        0x2de92c6fUL, 0x4a7484aaUL, 0x5cb0a9dcUL, 0x76f988daUL,
        0x983e5152UL, 0xa831c66dUL, 0xb00327c8UL, 0xbf597fc7UL,
        0xc6e00bf3UL, 0xd5a79147UL, 0x06ca6351UL, 0x14292967UL,
        0x27b70a85UL, 0x2e1b2138UL, 0x4d2c6dfcUL, 0x53380d13UL,
        0x650a7354UL, 0x766a0abbUL, 0x81c2c92eUL, 0x92722c85UL,
        0xa2bfe8a1UL, 0xa81a664bUL, 0xc24b8b70UL, 0xc76c51a3UL,
        0xd192e819UL, 0xd6990624UL, 0xf40e3585UL, 0x106aa070UL,
        0x19a4c116UL, 0x1e376c08UL, 0x2748774cUL, 0x34b0bcb5UL,
        0x391c0cb3UL, 0x4ed8aa4aUL, 0x5b9cca4fUL, 0x682e6ff3UL,
        0x748f82eeUL, 0x78a5636fUL, 0x84c87814UL, 0x8cc70208UL,
        0x90befffaUL, 0xa4506cebUL, 0xbef9a3f7UL, 0xc67178f2UL
    };
    ULONG W[64];
    ULONG a, b, c, d, e, f, g, h;
    ULONG t1, t2;
    ULONG i;

    for (i = 0; i < 16; ++i) {
        W[i] = ScLoadBe32(block + (i * 4));
    }
    for (i = 16; i < 64; ++i) {
        ULONG s0 = ScRoTr32(W[i - 15], 7) ^ ScRoTr32(W[i - 15], 18) ^ (W[i - 15] >> 3);
        ULONG s1 = ScRoTr32(W[i - 2], 17) ^ ScRoTr32(W[i - 2], 19) ^ (W[i - 2] >> 10);
        W[i] = W[i - 16] + s0 + W[i - 7] + s1;
    }

    a = ctx->State[0];
    b = ctx->State[1];
    c = ctx->State[2];
    d = ctx->State[3];
    e = ctx->State[4];
    f = ctx->State[5];
    g = ctx->State[6];
    h = ctx->State[7];

    for (i = 0; i < 64; ++i) {
        ULONG S1 = ScRoTr32(e, 6) ^ ScRoTr32(e, 11) ^ ScRoTr32(e, 25);
        ULONG ch = (e & f) ^ ((~e) & g);
        ULONG S0 = ScRoTr32(a, 2) ^ ScRoTr32(a, 13) ^ ScRoTr32(a, 22);
        ULONG maj = (a & b) ^ (a & c) ^ (b & c);

        t1 = h + S1 + ch + K[i] + W[i];
        t2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    ctx->State[0] += a;
    ctx->State[1] += b;
    ctx->State[2] += c;
    ctx->State[3] += d;
    ctx->State[4] += e;
    ctx->State[5] += f;
    ctx->State[6] += g;
    ctx->State[7] += h;
}

static VOID ScSha256Init(PSC_SHA256_CTX ctx)
{
    ctx->State[0] = 0x6a09e667UL;
    ctx->State[1] = 0xbb67ae85UL;
    ctx->State[2] = 0x3c6ef372UL;
    ctx->State[3] = 0xa54ff53aUL;
    ctx->State[4] = 0x510e527fUL;
    ctx->State[5] = 0x9b05688cUL;
    ctx->State[6] = 0x1f83d9abUL;
    ctx->State[7] = 0x5be0cd19UL;
    ctx->BitCount = 0;
    RtlZeroMemory(ctx->Buffer, sizeof(ctx->Buffer));
}

static VOID ScSha256Update(PSC_SHA256_CTX ctx, const UCHAR* data, ULONG len)
{
    ULONG offset = (ULONG)((ctx->BitCount >> 3) & 63ULL);
    ULONG partLen = 64 - offset;
    ULONG i = 0;

    if (!len) return;

    ctx->BitCount += ((ULONGLONG)len << 3);

    if (offset && len >= partLen) {
        RtlCopyMemory(ctx->Buffer + offset, data, partLen);
        ScSha256Transform(ctx, ctx->Buffer);
        offset = 0;
        i = partLen;
    }

    while (i + 63 < len) {
        ScSha256Transform(ctx, data + i);
        i += 64;
    }

    if (i < len) {
        RtlCopyMemory(ctx->Buffer + offset, data + i, len - i);
    }
}

static VOID ScSha256Final(PSC_SHA256_CTX ctx, UCHAR digest[32])
{
    UCHAR pad[64] = { 0x80 };
    UCHAR lengthBytes[8];
    ULONG i;
    ULONG offset = (ULONG)((ctx->BitCount >> 3) & 63ULL);
    ULONG padLen = (offset < 56) ? (56 - offset) : (120 - offset);

    ScStoreBe64(lengthBytes, ctx->BitCount);
    ScSha256Update(ctx, pad, padLen);
    ScSha256Update(ctx, lengthBytes, sizeof(lengthBytes));

    for (i = 0; i < 8; ++i) {
        ScStoreBe32(digest + (i * 4), ctx->State[i]);
    }
}

static VOID ScSha256(const UCHAR* data, ULONG len, UCHAR digest[32])
{
    SC_SHA256_CTX ctx;
    ScSha256Init(&ctx);
    ScSha256Update(&ctx, data, len);
    ScSha256Final(&ctx, digest);
}

static VOID ScHmacSha256(const UCHAR* key, ULONG keyLen, const UCHAR* data, ULONG dataLen, UCHAR digest[32])
{
    UCHAR keyBlock[64];
    UCHAR ipad[64];
    UCHAR opad[64];
    UCHAR innerDigest[32];
    ULONG i;
    SC_SHA256_CTX ctx;

    RtlZeroMemory(keyBlock, sizeof(keyBlock));
    if (keyLen > sizeof(keyBlock)) {
        ScSha256(key, keyLen, keyBlock);
    } else if (keyLen > 0) {
        RtlCopyMemory(keyBlock, key, keyLen);
    }

    for (i = 0; i < sizeof(keyBlock); ++i) {
        ipad[i] = keyBlock[i] ^ 0x36;
        opad[i] = keyBlock[i] ^ 0x5c;
    }

    ScSha256Init(&ctx);
    ScSha256Update(&ctx, ipad, sizeof(ipad));
    if (dataLen > 0) {
        ScSha256Update(&ctx, data, dataLen);
    }
    ScSha256Final(&ctx, innerDigest);

    ScSha256Init(&ctx);
    ScSha256Update(&ctx, opad, sizeof(opad));
    ScSha256Update(&ctx, innerDigest, sizeof(innerDigest));
    ScSha256Final(&ctx, digest);
}

static VOID ScBuildAuthPrefix(const SECURE_CHANNEL_HEADER* header, UCHAR prefix[30])
{
    ULONG i = 0;

    ScStoreBe32(prefix + i, header->Magic); i += 4;
    prefix[i++] = header->Version;
    prefix[i++] = header->MessageType;
    prefix[i++] = (UCHAR)(header->Reserved >> 8);
    prefix[i++] = (UCHAR)(header->Reserved);
    ScStoreBe32(prefix + i, header->Sequence); i += 4;
    ScStoreBe32(prefix + i, header->PlaintextLength); i += 4;
    RtlCopyMemory(prefix + i, header->Nonce, SECURE_CHANNEL_NONCE_SIZE);
}

static VOID ScComputeTag(const SECURE_CHANNEL_HEADER* header, const UCHAR* ciphertext, ULONG length, UCHAR tag[SECURE_CHANNEL_TAG_SIZE])
{
    UCHAR prefix[30];
    SC_SHA256_CTX ctx;
    UCHAR keyBlock[64];
    UCHAR ipad[64];
    UCHAR opad[64];
    UCHAR innerDigest[32];
    ULONG i;

    RtlZeroMemory(keyBlock, sizeof(keyBlock));
    RtlCopyMemory(keyBlock, g_SecureChannelKey, sizeof(g_SecureChannelKey));
    for (i = 0; i < sizeof(keyBlock); ++i) {
        ipad[i] = keyBlock[i] ^ 0x36;
        opad[i] = keyBlock[i] ^ 0x5c;
    }

    ScBuildAuthPrefix(header, prefix);

    ScSha256Init(&ctx);
    ScSha256Update(&ctx, ipad, sizeof(ipad));
    ScSha256Update(&ctx, prefix, sizeof(prefix));
    if (length > 0) {
        ScSha256Update(&ctx, ciphertext, length);
    }
    ScSha256Final(&ctx, innerDigest);

    ScSha256Init(&ctx);
    ScSha256Update(&ctx, opad, sizeof(opad));
    ScSha256Update(&ctx, innerDigest, sizeof(innerDigest));
    ScSha256Final(&ctx, tag);
}

static VOID ScXorStream(const UCHAR nonce[SECURE_CHANNEL_NONCE_SIZE], ULONG sequence, UCHAR* buffer, ULONG length)
{
    ULONG counter = 0;
    ULONG offset = 0;
    UCHAR input[32];
    UCHAR block[32];
    ULONG i;

    while (offset < length) {
        ULONG remaining = length - offset;
        ULONG chunk = remaining > sizeof(block) ? (ULONG)sizeof(block) : remaining;

        RtlCopyMemory(input, nonce, SECURE_CHANNEL_NONCE_SIZE);
        ScStoreBe32(input + SECURE_CHANNEL_NONCE_SIZE, sequence);
        ScStoreBe32(input + SECURE_CHANNEL_NONCE_SIZE + 4, counter);
        ScStoreBe32(input + SECURE_CHANNEL_NONCE_SIZE + 8, length);
        ScStoreBe32(input + SECURE_CHANNEL_NONCE_SIZE + 12, counter ^ 0xA5A5A5A5u);
        ScHmacSha256(g_SecureChannelKey, (ULONG)sizeof(g_SecureChannelKey), input, (ULONG)sizeof(input), block);

        for (i = 0; i < chunk; ++i) {
            buffer[offset + i] ^= block[i];
        }

        offset += chunk;
        ++counter;
    }
}

static BOOLEAN ScConstantTimeEquals(const UCHAR* lhs, const UCHAR* rhs, ULONG len)
{
    UCHAR diff = 0;
    ULONG i;
    for (i = 0; i < len; ++i) {
        diff |= lhs[i] ^ rhs[i];
    }
    return diff == 0;
}

#ifdef _KERNEL_MODE
static VOID ScFillNonce(UCHAR nonce[SECURE_CHANNEL_NONCE_SIZE], ULONG sequence)
{
    LARGE_INTEGER time;
    ULONGLONG perf = KeQueryPerformanceCounter(NULL).QuadPart;

    KeQuerySystemTime(&time);
    ScStoreBe64(nonce, (ULONGLONG)time.QuadPart);
    ScStoreBe32(nonce + 8, sequence);
    ScStoreBe32(nonce + 12, (ULONG)(perf ^ (perf >> 32)));
}
#else
static VOID ScFillNonce(UCHAR nonce[SECURE_CHANNEL_NONCE_SIZE], ULONG sequence)
{
    LARGE_INTEGER counter;
    ULONGLONG ticks = GetTickCount64();

    QueryPerformanceCounter(&counter);
    ScStoreBe64(nonce, ticks);
    ScStoreBe32(nonce + 8, sequence);
    ScStoreBe32(nonce + 12, (ULONG)(counter.QuadPart ^ (counter.QuadPart >> 32)));
}
#endif

static VOID ScEncryptMessage(UCHAR messageType, ULONG sequence, UCHAR* buffer, ULONG length, PSECURE_CHANNEL_HEADER header)
{
    RtlZeroMemory(header, sizeof(*header));
    header->Magic = SECURE_CHANNEL_MAGIC;
    header->Version = SECURE_CHANNEL_VERSION;
    header->MessageType = messageType;
    header->Sequence = sequence;
    header->PlaintextLength = length;
    ScFillNonce(header->Nonce, sequence);
    if (length > 0) {
        ScXorStream(header->Nonce, sequence, buffer, length);
    }
    ScComputeTag(header, buffer, length, header->Tag);
}

static BOOLEAN ScDecryptMessage(const SECURE_CHANNEL_HEADER* header, UCHAR expectedType, UCHAR* buffer, ULONG length)
{
    UCHAR expectedTag[SECURE_CHANNEL_TAG_SIZE];

    if (!header || header->Magic != SECURE_CHANNEL_MAGIC ||
        header->Version != SECURE_CHANNEL_VERSION ||
        header->MessageType != expectedType ||
        header->PlaintextLength != length) {
        return FALSE;
    }

    ScComputeTag(header, buffer, length, expectedTag);
    if (!ScConstantTimeEquals(expectedTag, header->Tag, SECURE_CHANNEL_TAG_SIZE)) {
        return FALSE;
    }

    if (length > 0) {
        ScXorStream(header->Nonce, header->Sequence, buffer, length);
    }
    return TRUE;
}

#endif
