#include "keel/crypto/aes.h"

#include "keel/atomic.h"
#include "keel/crypto/ct.h"
#include "keel/memory.h"

#if defined(__x86_64__) || defined(_M_X64)
    #include <emmintrin.h>
    #include <wmmintrin.h>
    #if defined(_MSC_VER)
        #include <intrin.h>
    #endif
#elif defined(__aarch64__) || defined(_M_ARM64)
    #if defined(__clang__) || defined(__GNUC__)
        #include <arm_neon.h>
    #endif
    #if !defined(KEEL_FREESTANDING) && defined(__linux__)
        #include <sys/auxv.h>
    #endif
    #if !defined(KEEL_FREESTANDING) && defined(_WIN32)
        extern "C" __declspec(dllimport) i32 __stdcall IsProcessorFeaturePresent(u32 feature);
    #endif
#endif

#if (defined(__clang__) || defined(__GNUC__)) && (defined(__x86_64__) || defined(_M_X64))
    #define KEEL_AES_X86_HW_TARGET __attribute__((target("aes,pclmul,ssse3")))
#elif (defined(__clang__) || defined(__GNUC__)) && (defined(__aarch64__) || defined(_M_ARM64))
    #define KEEL_AES_ARM_HW_TARGET __attribute__((target("aes")))
#endif

namespace keel::crypto {

namespace {

[[nodiscard]] constexpr u32 load_be32(const u8* p) noexcept {
    return (as<u32>(p[0]) << 24u) | (as<u32>(p[1]) << 16u) | (as<u32>(p[2]) << 8u) | as<u32>(p[3]);
}

constexpr void store_be32(u8* p, u32 v) noexcept {
    p[0] = as<u8>((v >> 24u) & 0xFFu);
    p[1] = as<u8>((v >> 16u) & 0xFFu);
    p[2] = as<u8>((v >> 8u) & 0xFFu);
    p[3] = as<u8>(v & 0xFFu);
}

[[nodiscard]] constexpr u64 load_be64(const u8* p) noexcept {
    return (as<u64>(p[0]) << 56u) | (as<u64>(p[1]) << 48u) | (as<u64>(p[2]) << 40u) |
           (as<u64>(p[3]) << 32u) | (as<u64>(p[4]) << 24u) | (as<u64>(p[5]) << 16u) |
           (as<u64>(p[6]) << 8u) | as<u64>(p[7]);
}

constexpr void store_be64(u8* p, u64 v) noexcept {
    p[0] = as<u8>((v >> 56u) & 0xFFu);
    p[1] = as<u8>((v >> 48u) & 0xFFu);
    p[2] = as<u8>((v >> 40u) & 0xFFu);
    p[3] = as<u8>((v >> 32u) & 0xFFu);
    p[4] = as<u8>((v >> 24u) & 0xFFu);
    p[5] = as<u8>((v >> 16u) & 0xFFu);
    p[6] = as<u8>((v >> 8u) & 0xFFu);
    p[7] = as<u8>(v & 0xFFu);
}

[[nodiscard]] constexpr u8 rotl8(u8 x, u32 n) noexcept {
    return as<u8>((as<u32>(x) << n) | (as<u32>(x) >> (8u - n)));
}

// Branchless multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1 (0x11B).
[[nodiscard]] constexpr u8 gf_mul(u8 a, u8 b) noexcept {
    u8 p = 0u;
    for (u32 i = 0u; i < 8u; ++i) {
        const u8 bit_mask = as<u8>(0u - as<u32>(b & 1u));
        p = as<u8>(p ^ (a & bit_mask));
        const u8 hi_mask = as<u8>(0u - as<u32>((a >> 7u) & 1u));
        a = as<u8>((a << 1u) ^ (0x1Bu & hi_mask));
        b = as<u8>(b >> 1u);
    }
    return p;
}

[[nodiscard]] constexpr u8 gf_xtime(u8 a) noexcept {
    const u8 hi_mask = as<u8>(0u - as<u32>((a >> 7u) & 1u));
    return as<u8>((a << 1u) ^ (0x1Bu & hi_mask));
}

// Constant-time multiplicative inverse in GF(2^8): a^254 (maps 0 -> 0).
[[nodiscard]] constexpr u8 gf_inv(u8 a) noexcept {
    const u8 a2 = gf_mul(a, a);
    const u8 a3 = gf_mul(a2, a);
    const u8 a6 = gf_mul(a3, a3);
    const u8 a12 = gf_mul(a6, a6);
    const u8 a14 = gf_mul(a12, a2);
    const u8 a15 = gf_mul(a14, a);
    const u8 a30 = gf_mul(a15, a15);
    const u8 a60 = gf_mul(a30, a30);
    const u8 a120 = gf_mul(a60, a60);
    const u8 a126 = gf_mul(a120, a6);
    const u8 a127 = gf_mul(a126, a);
    return gf_mul(a127, a127);
}

[[nodiscard]] constexpr u8 sbox(u8 a) noexcept {
    const u8 x = gf_inv(a);
    return as<u8>(x ^ rotl8(x, 1u) ^ rotl8(x, 2u) ^ rotl8(x, 3u) ^ rotl8(x, 4u) ^ 0x63u);
}

[[nodiscard]] constexpr u8 inv_sbox(u8 a) noexcept {
    const u8 y = as<u8>(rotl8(a, 1u) ^ rotl8(a, 3u) ^ rotl8(a, 6u) ^ 0x05u);
    return gf_inv(y);
}

[[nodiscard]] constexpr u32 sub_word(u32 w) noexcept {
    return (as<u32>(sbox(as<u8>(w >> 24u))) << 24u) |
           (as<u32>(sbox(as<u8>((w >> 16u) & 0xFFu))) << 16u) |
           (as<u32>(sbox(as<u8>((w >> 8u) & 0xFFu))) << 8u) |
           as<u32>(sbox(as<u8>(w & 0xFFu)));
}

[[nodiscard]] constexpr u32 rot_word(u32 w) noexcept {
    return (w << 8u) | (w >> 24u);
}

void add_round_key(u8 s[16], const u32 rk[4]) noexcept {
    for (usize c = 0u; c < 4u; ++c) {
        const u32 w = rk[c];
        s[4u * c + 0u] = as<u8>(s[4u * c + 0u] ^ as<u8>((w >> 24u) & 0xFFu));
        s[4u * c + 1u] = as<u8>(s[4u * c + 1u] ^ as<u8>((w >> 16u) & 0xFFu));
        s[4u * c + 2u] = as<u8>(s[4u * c + 2u] ^ as<u8>((w >> 8u) & 0xFFu));
        s[4u * c + 3u] = as<u8>(s[4u * c + 3u] ^ as<u8>(w & 0xFFu));
    }
}

void sub_bytes(u8 s[16]) noexcept {
    for (usize i = 0u; i < 16u; ++i) s[i] = sbox(s[i]);
}

void inv_sub_bytes(u8 s[16]) noexcept {
    for (usize i = 0u; i < 16u; ++i) s[i] = inv_sbox(s[i]);
}

void shift_rows(u8 s[16]) noexcept {
    u8 t = s[1];
    s[1] = s[5];
    s[5] = s[9];
    s[9] = s[13];
    s[13] = t;

    t = s[2];
    s[2] = s[10];
    s[10] = t;
    t = s[6];
    s[6] = s[14];
    s[14] = t;

    t = s[15];
    s[15] = s[11];
    s[11] = s[7];
    s[7] = s[3];
    s[3] = t;
}

void inv_shift_rows(u8 s[16]) noexcept {
    u8 t = s[13];
    s[13] = s[9];
    s[9] = s[5];
    s[5] = s[1];
    s[1] = t;

    t = s[2];
    s[2] = s[10];
    s[10] = t;
    t = s[6];
    s[6] = s[14];
    s[14] = t;

    t = s[3];
    s[3] = s[7];
    s[7] = s[11];
    s[11] = s[15];
    s[15] = t;
}

void mix_columns(u8 s[16]) noexcept {
    for (usize c = 0u; c < 4u; ++c) {
        const usize i = 4u * c;
        const u8 a0 = s[i + 0u];
        const u8 a1 = s[i + 1u];
        const u8 a2 = s[i + 2u];
        const u8 a3 = s[i + 3u];
        const u8 x = as<u8>(a0 ^ a1 ^ a2 ^ a3);
        s[i + 0u] = as<u8>(a0 ^ x ^ gf_xtime(as<u8>(a0 ^ a1)));
        s[i + 1u] = as<u8>(a1 ^ x ^ gf_xtime(as<u8>(a1 ^ a2)));
        s[i + 2u] = as<u8>(a2 ^ x ^ gf_xtime(as<u8>(a2 ^ a3)));
        s[i + 3u] = as<u8>(a3 ^ x ^ gf_xtime(as<u8>(a3 ^ a0)));
    }
}

void inv_mix_columns(u8 s[16]) noexcept {
    for (usize c = 0u; c < 4u; ++c) {
        const usize i = 4u * c;
        const u8 a0 = s[i + 0u];
        const u8 a1 = s[i + 1u];
        const u8 a2 = s[i + 2u];
        const u8 a3 = s[i + 3u];
        const u8 u = gf_xtime(gf_xtime(as<u8>(a0 ^ a2)));
        const u8 v = gf_xtime(gf_xtime(as<u8>(a1 ^ a3)));
        s[i + 0u] = as<u8>(a0 ^ u);
        s[i + 1u] = as<u8>(a1 ^ v);
        s[i + 2u] = as<u8>(a2 ^ u);
        s[i + 3u] = as<u8>(a3 ^ v);
    }
    mix_columns(s);
}

void inc_be128(u8 ctr[16]) noexcept {
    for (usize i = 16u; i-- > 0u;) {
        ctr[i] = as<u8>(ctr[i] + 1u);
        if (ctr[i] != 0u) break;
    }
}

void inc_be32(u8 ctr[16]) noexcept {
    const u32 c = load_be32(ctr + 12u) + 1u;
    store_be32(ctr + 12u, c);
}

// ---------------------------------------------------------------------------
// Runtime CPU detection for hardware AES & carryless GHASH
// ---------------------------------------------------------------------------
constexpr u8 kCpuProbedBit = 1u << 0;
constexpr u8 kCpuAesHwBit = 1u << 1;
constexpr u8 kCpuGhashHwBit = 1u << 2;

constinit Atomic<u8> g_aes_cpu_flags{0u};

[[nodiscard]] u8 detect_aes_cpu_flags() noexcept {
    u8 cached = g_aes_cpu_flags.load(MemoryOrder::Acquire);
    if ((cached & kCpuProbedBit) != 0u) return cached;

    u8 flags = kCpuProbedBit;
#if defined(__x86_64__) || defined(_M_X64)
    u32 max_leaf = 0u;
    u32 ecx1 = 0u;
    #if defined(_MSC_VER)
        i32 regs[4] = {};
        __cpuid(regs, 0);
        max_leaf = as<u32>(regs[0]);
        if (max_leaf >= 1u) {
            __cpuid(regs, 1);
            ecx1 = as<u32>(regs[2]);
        }
    #else
        u32 eax = 0u, ebx = 0u, ecx = 0u, edx = 0u;
        __asm__ volatile("cpuid"
                         : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                         : "a"(0u), "c"(0u));
        max_leaf = eax;
        if (max_leaf >= 1u) {
            __asm__ volatile("cpuid"
                             : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                             : "a"(1u), "c"(0u));
            ecx1 = ecx;
        }
    #endif
    const bool has_ssse3 = (ecx1 & (1u << 9u)) != 0u;
    const bool has_aes = (ecx1 & (1u << 25u)) != 0u;
    const bool has_pclmul = (ecx1 & (1u << 1u)) != 0u;
    if (has_ssse3 && has_aes) flags = as<u8>(flags | kCpuAesHwBit);
    if (has_ssse3 && has_pclmul) flags = as<u8>(flags | kCpuGhashHwBit);
#elif defined(__aarch64__) || defined(_M_ARM64)
    #if defined(KEEL_FREESTANDING) && (defined(__clang__) || defined(__GNUC__))
        u64 isar0 = 0u;
        __asm__ volatile("mrs %0, id_aa64isar0_el1" : "=r"(isar0));
        const u64 aes_field = (isar0 >> 4u) & 0xFu;
        if (aes_field >= 1u) flags = as<u8>(flags | kCpuAesHwBit);
        if (aes_field >= 2u) flags = as<u8>(flags | kCpuGhashHwBit);
    #elif defined(__APPLE__) && (defined(__clang__) || defined(__GNUC__))
        flags = as<u8>(flags | kCpuAesHwBit | kCpuGhashHwBit);
    #elif defined(__linux__) && (defined(__clang__) || defined(__GNUC__))
        const u64 hwcap = as<u64>(::getauxval(16u /* AT_HWCAP */));
        if ((hwcap & (1ULL << 3u)) != 0u) flags = as<u8>(flags | kCpuAesHwBit);
        if ((hwcap & (1ULL << 4u)) != 0u) flags = as<u8>(flags | kCpuGhashHwBit);
    #elif defined(_WIN32)
        if (::IsProcessorFeaturePresent(30u /* PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE */) != 0) {
            flags = as<u8>(flags | kCpuAesHwBit | kCpuGhashHwBit);
        }
    #endif
#endif

    g_aes_cpu_flags.store(flags, MemoryOrder::Release);
    return flags;
}

// ---------------------------------------------------------------------------
// Hardware-accelerated AES-NI (x86_64) & ARMv8 Crypto (AArch64)
// ---------------------------------------------------------------------------
#if defined(__x86_64__) || defined(_M_X64)

#if defined(KEEL_AES_X86_HW_TARGET)
KEEL_AES_X86_HW_TARGET
#endif
void aes_prepare_dec_rk_hw(const u8 enc_rk[240], u8 dec_rk[240], usize nr) noexcept {
    const auto* er = reinterpret_cast<const __m128i*>(enc_rk);
    auto* dr = reinterpret_cast<__m128i*>(dec_rk);
    _mm_store_si128(&dr[0], _mm_load_si128(&er[nr]));
    for (usize r = 1u; r < nr; ++r) {
        _mm_store_si128(&dr[r], _mm_aesimc_si128(_mm_load_si128(&er[nr - r])));
    }
    _mm_store_si128(&dr[nr], _mm_load_si128(&er[0]));
}

#if defined(KEEL_AES_X86_HW_TARGET)
KEEL_AES_X86_HW_TARGET
#endif
void aes_encrypt_block_hw(const u8 enc_rk[240], usize nr, const u8 in[16], u8 out[16]) noexcept {
    const auto* rk = reinterpret_cast<const __m128i*>(enc_rk);
    __m128i s = _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(in)), _mm_load_si128(&rk[0]));
    for (usize r = 1u; r < nr; ++r) {
        s = _mm_aesenc_si128(s, _mm_load_si128(&rk[r]));
    }
    s = _mm_aesenclast_si128(s, _mm_load_si128(&rk[nr]));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out), s);
}

#if defined(KEEL_AES_X86_HW_TARGET)
KEEL_AES_X86_HW_TARGET
#endif
void aes_decrypt_block_hw(const u8 dec_rk[240], usize nr, const u8 in[16], u8 out[16]) noexcept {
    const auto* rk = reinterpret_cast<const __m128i*>(dec_rk);
    __m128i s = _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(in)), _mm_load_si128(&rk[0]));
    for (usize r = 1u; r < nr; ++r) {
        s = _mm_aesdec_si128(s, _mm_load_si128(&rk[r]));
    }
    s = _mm_aesdeclast_si128(s, _mm_load_si128(&rk[nr]));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out), s);
}

#if defined(KEEL_AES_X86_HW_TARGET)
KEEL_AES_X86_HW_TARGET
#endif
void gctr_xor_hw(const u8 enc_rk[240], usize nr, const u8 icb[16], const u8* in, u8* out, usize len) noexcept {
    const auto* rk = reinterpret_cast<const __m128i*>(enc_rk);
    u8 cb[16];
    mem_copy(cb, icb, 16u);
    usize off = 0u;
    while (off + 64u <= len) {
        u8 c0[16], c1[16], c2[16], c3[16];
        mem_copy(c0, cb, 16u);
        inc_be32(cb);
        mem_copy(c1, cb, 16u);
        inc_be32(cb);
        mem_copy(c2, cb, 16u);
        inc_be32(cb);
        mem_copy(c3, cb, 16u);
        inc_be32(cb);

        const __m128i k0 = _mm_load_si128(&rk[0]);
        __m128i s0 = _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(c0)), k0);
        __m128i s1 = _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(c1)), k0);
        __m128i s2 = _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(c2)), k0);
        __m128i s3 = _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(c3)), k0);
        for (usize r = 1u; r < nr; ++r) {
            const __m128i kr = _mm_load_si128(&rk[r]);
            s0 = _mm_aesenc_si128(s0, kr);
            s1 = _mm_aesenc_si128(s1, kr);
            s2 = _mm_aesenc_si128(s2, kr);
            s3 = _mm_aesenc_si128(s3, kr);
        }
        const __m128i kl = _mm_load_si128(&rk[nr]);
        s0 = _mm_aesenclast_si128(s0, kl);
        s1 = _mm_aesenclast_si128(s1, kl);
        s2 = _mm_aesenclast_si128(s2, kl);
        s3 = _mm_aesenclast_si128(s3, kl);

        const __m128i p0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off));
        const __m128i p1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off + 16u));
        const __m128i p2 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off + 32u));
        const __m128i p3 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off + 48u));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off), _mm_xor_si128(p0, s0));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off + 16u), _mm_xor_si128(p1, s1));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off + 32u), _mm_xor_si128(p2, s2));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off + 48u), _mm_xor_si128(p3, s3));
        off += 64u;
    }
    u8 ks[16];
    while (off < len) {
        aes_encrypt_block_hw(enc_rk, nr, cb, ks);
        inc_be32(cb);
        const usize n = (len - off < 16u) ? (len - off) : 16u;
        for (usize i = 0u; i < n; ++i) out[off + i] = as<u8>(in[off + i] ^ ks[i]);
        off += n;
    }
    detail::secure_zero_raw(cb, sizeof(cb));
    detail::secure_zero_raw(ks, sizeof(ks));
}

#if defined(KEEL_AES_X86_HW_TARGET)
KEEL_AES_X86_HW_TARGET
#endif
void ghash_mul_hw(u64 h_hi, u64 h_lo, u8 y_bytes[16]) noexcept {
    const u64 x_hi = load_be64(y_bytes);
    const u64 x_lo = load_be64(y_bytes + 8u);

    const __m128i x = _mm_set_epi64x(as<i64>(x_hi), as<i64>(x_lo));
    const __m128i h = _mm_set_epi64x(as<i64>(h_hi), as<i64>(h_lo));
    const __m128i lo = _mm_clmulepi64_si128(x, h, 0x00);
    const __m128i hi = _mm_clmulepi64_si128(x, h, 0x11);
    const __m128i mx = _mm_xor_si128(x, _mm_srli_si128(x, 8));
    const __m128i mh = _mm_xor_si128(h, _mm_srli_si128(h, 8));
    const __m128i mid = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(mx, mh, 0x00), lo), hi);

    alignas(16) u64 lo_w[2];
    alignas(16) u64 hi_w[2];
    alignas(16) u64 mid_w[2];
    _mm_store_si128(reinterpret_cast<__m128i*>(lo_w), lo);
    _mm_store_si128(reinterpret_cast<__m128i*>(hi_w), hi);
    _mm_store_si128(reinterpret_cast<__m128i*>(mid_w), mid);

    u64 z0 = lo_w[0];
    u64 z1 = lo_w[1] ^ mid_w[0];
    u64 z2 = hi_w[0] ^ mid_w[1];
    u64 z3 = hi_w[1];

    // Shift 255-bit reflected product left by 1 bit.
    z3 = (z3 << 1u) | (z2 >> 63u);
    z2 = (z2 << 1u) | (z1 >> 63u);
    z1 = (z1 << 1u) | (z0 >> 63u);
    z0 = z0 << 1u;

    // Exact reduction modulo y^128 + y^127 + y^126 + y^121 + 1.
    z1 ^= (z0 << 63u) ^ (z0 << 62u) ^ (z0 << 57u);
    z2 ^= z0 ^ (z0 >> 1u) ^ (z0 >> 2u) ^ (z0 >> 7u);
    z2 ^= (z1 << 63u) ^ (z1 << 62u) ^ (z1 << 57u);
    z3 ^= z1 ^ (z1 >> 1u) ^ (z1 >> 2u) ^ (z1 >> 7u);

    store_be64(y_bytes, z3);
    store_be64(y_bytes + 8u, z2);
}

#elif (defined(__aarch64__) || defined(_M_ARM64)) && (defined(__clang__) || defined(__GNUC__))

KEEL_AES_ARM_HW_TARGET
void aes_prepare_dec_rk_hw(const u8 enc_rk[240], u8 dec_rk[240], usize nr) noexcept {
    vst1q_u8(dec_rk, vld1q_u8(enc_rk + 16u * nr));
    for (usize r = 1u; r < nr; ++r) {
        vst1q_u8(dec_rk + 16u * r, vaesimcq_u8(vld1q_u8(enc_rk + 16u * (nr - r))));
    }
    vst1q_u8(dec_rk + 16u * nr, vld1q_u8(enc_rk));
}

KEEL_AES_ARM_HW_TARGET
void aes_encrypt_block_hw(const u8 enc_rk[240], usize nr, const u8 in[16], u8 out[16]) noexcept {
    uint8x16_t s = vld1q_u8(in);
    for (usize r = 0u; r < nr - 1u; ++r) {
        s = vaesmcq_u8(vaeseq_u8(s, vld1q_u8(enc_rk + 16u * r)));
    }
    s = vaeseq_u8(s, vld1q_u8(enc_rk + 16u * (nr - 1u)));
    s = veorq_u8(s, vld1q_u8(enc_rk + 16u * nr));
    vst1q_u8(out, s);
}

KEEL_AES_ARM_HW_TARGET
void aes_decrypt_block_hw(const u8 dec_rk[240], usize nr, const u8 in[16], u8 out[16]) noexcept {
    uint8x16_t s = vld1q_u8(in);
    for (usize r = 0u; r < nr - 1u; ++r) {
        s = vaesimcq_u8(vaesdq_u8(s, vld1q_u8(dec_rk + 16u * r)));
    }
    s = vaesdq_u8(s, vld1q_u8(dec_rk + 16u * (nr - 1u)));
    s = veorq_u8(s, vld1q_u8(dec_rk + 16u * nr));
    vst1q_u8(out, s);
}

KEEL_AES_ARM_HW_TARGET
void gctr_xor_hw(const u8 enc_rk[240], usize nr, const u8 icb[16], const u8* in, u8* out, usize len) noexcept {
    u8 cb[16];
    mem_copy(cb, icb, 16u);
    usize off = 0u;
    while (off + 64u <= len) {
        u8 c0[16], c1[16], c2[16], c3[16];
        mem_copy(c0, cb, 16u);
        inc_be32(cb);
        mem_copy(c1, cb, 16u);
        inc_be32(cb);
        mem_copy(c2, cb, 16u);
        inc_be32(cb);
        mem_copy(c3, cb, 16u);
        inc_be32(cb);

        uint8x16_t s0 = vld1q_u8(c0);
        uint8x16_t s1 = vld1q_u8(c1);
        uint8x16_t s2 = vld1q_u8(c2);
        uint8x16_t s3 = vld1q_u8(c3);
        for (usize r = 0u; r < nr - 1u; ++r) {
            const uint8x16_t kr = vld1q_u8(enc_rk + 16u * r);
            s0 = vaesmcq_u8(vaeseq_u8(s0, kr));
            s1 = vaesmcq_u8(vaeseq_u8(s1, kr));
            s2 = vaesmcq_u8(vaeseq_u8(s2, kr));
            s3 = vaesmcq_u8(vaeseq_u8(s3, kr));
        }
        const uint8x16_t kp = vld1q_u8(enc_rk + 16u * (nr - 1u));
        const uint8x16_t kl = vld1q_u8(enc_rk + 16u * nr);
        s0 = veorq_u8(vaeseq_u8(s0, kp), kl);
        s1 = veorq_u8(vaeseq_u8(s1, kp), kl);
        s2 = veorq_u8(vaeseq_u8(s2, kp), kl);
        s3 = veorq_u8(vaeseq_u8(s3, kp), kl);

        vst1q_u8(out + off, veorq_u8(vld1q_u8(in + off), s0));
        vst1q_u8(out + off + 16u, veorq_u8(vld1q_u8(in + off + 16u), s1));
        vst1q_u8(out + off + 32u, veorq_u8(vld1q_u8(in + off + 32u), s2));
        vst1q_u8(out + off + 48u, veorq_u8(vld1q_u8(in + off + 48u), s3));
        off += 64u;
    }
    u8 ks[16];
    while (off < len) {
        aes_encrypt_block_hw(enc_rk, nr, cb, ks);
        inc_be32(cb);
        const usize n = (len - off < 16u) ? (len - off) : 16u;
        for (usize i = 0u; i < n; ++i) out[off + i] = as<u8>(in[off + i] ^ ks[i]);
        off += n;
    }
    detail::secure_zero_raw(cb, sizeof(cb));
    detail::secure_zero_raw(ks, sizeof(ks));
}

KEEL_AES_ARM_HW_TARGET
void ghash_mul_hw(u64 h_hi, u64 h_lo, u8 y_bytes[16]) noexcept {
    const u64 x_hi = load_be64(y_bytes);
    const u64 x_lo = load_be64(y_bytes + 8u);

    const uint64x2_t lo = vreinterpretq_u64_p128(vmull_p64(as<poly64_t>(x_lo), as<poly64_t>(h_lo)));
    const uint64x2_t hi = vreinterpretq_u64_p128(vmull_p64(as<poly64_t>(x_hi), as<poly64_t>(h_hi)));
    const uint64x2_t mid_raw =
        vreinterpretq_u64_p128(vmull_p64(as<poly64_t>(x_lo ^ x_hi), as<poly64_t>(h_lo ^ h_hi)));
    const uint64x2_t mid = veorq_u64(veorq_u64(mid_raw, lo), hi);

    u64 z0 = vgetq_lane_u64(lo, 0);
    u64 z1 = vgetq_lane_u64(lo, 1) ^ vgetq_lane_u64(mid, 0);
    u64 z2 = vgetq_lane_u64(hi, 0) ^ vgetq_lane_u64(mid, 1);
    u64 z3 = vgetq_lane_u64(hi, 1);

    z3 = (z3 << 1u) | (z2 >> 63u);
    z2 = (z2 << 1u) | (z1 >> 63u);
    z1 = (z1 << 1u) | (z0 >> 63u);
    z0 = z0 << 1u;

    z1 ^= (z0 << 63u) ^ (z0 << 62u) ^ (z0 << 57u);
    z2 ^= z0 ^ (z0 >> 1u) ^ (z0 >> 2u) ^ (z0 >> 7u);
    z2 ^= (z1 << 63u) ^ (z1 << 62u) ^ (z1 << 57u);
    z3 ^= z1 ^ (z1 >> 1u) ^ (z1 >> 2u) ^ (z1 >> 7u);

    store_be64(y_bytes, z3);
    store_be64(y_bytes + 8u, z2);
}

#endif

// Constant-time 64x64 -> 128-bit carryless multiply fallback (BearSSL 4-slice trick).
void bmul64_sw(u64 x, u64 y, u64& lo, u64& hi) noexcept {
    const u64 x0 = x & 0x1111111111111111ULL;
    const u64 x1 = x & 0x2222222222222222ULL;
    const u64 x2 = x & 0x4444444444444444ULL;
    const u64 x3 = x & 0x8888888888888888ULL;
    const u64 y0 = y & 0x1111111111111111ULL;
    const u64 y1 = y & 0x2222222222222222ULL;
    const u64 y2 = y & 0x4444444444444444ULL;
    const u64 y3 = y & 0x8888888888888888ULL;

    u64 z0 = (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1);
    u64 z1 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2);
    u64 z2 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3);
    u64 z3 = (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0);

    z0 &= 0x1111111111111111ULL;
    z1 &= 0x2222222222222222ULL;
    z2 &= 0x4444444444444444ULL;
    z3 &= 0x8888888888888888ULL;
    lo = z0 | z1 | z2 | z3;

    // Upper 64 bits via exact bit-reversal of operands (zero table lookups).
    auto rev64 = [](u64 v) noexcept -> u64 {
        v = ((v & 0x5555555555555555ULL) << 1u) | ((v >> 1u) & 0x5555555555555555ULL);
        v = ((v & 0x3333333333333333ULL) << 2u) | ((v >> 2u) & 0x3333333333333333ULL);
        v = ((v & 0x0F0F0F0F0F0F0F0FULL) << 4u) | ((v >> 4u) & 0x0F0F0F0F0F0F0F0FULL);
        v = ((v & 0x00FF00FF00FF00FFULL) << 8u) | ((v >> 8u) & 0x00FF00FF00FF00FFULL);
        v = ((v & 0x0000FFFF0000FFFFULL) << 16u) | ((v >> 16u) & 0x0000FFFF0000FFFFULL);
        return (v << 32u) | (v >> 32u);
    };
    const u64 rx = rev64(x);
    const u64 ry = rev64(y);
    const u64 rx0 = rx & 0x1111111111111111ULL;
    const u64 rx1 = rx & 0x2222222222222222ULL;
    const u64 rx2 = rx & 0x4444444444444444ULL;
    const u64 rx3 = rx & 0x8888888888888888ULL;
    const u64 ry0 = ry & 0x1111111111111111ULL;
    const u64 ry1 = ry & 0x2222222222222222ULL;
    const u64 ry2 = ry & 0x4444444444444444ULL;
    const u64 ry3 = ry & 0x8888888888888888ULL;
    u64 h0 = ((rx0 * ry0) ^ (rx1 * ry3) ^ (rx2 * ry2) ^ (rx3 * ry1)) & 0x1111111111111111ULL;
    u64 h1 = ((rx0 * ry1) ^ (rx1 * ry0) ^ (rx2 * ry3) ^ (rx3 * ry2)) & 0x2222222222222222ULL;
    u64 h2 = ((rx0 * ry2) ^ (rx1 * ry1) ^ (rx2 * ry0) ^ (rx3 * ry3)) & 0x4444444444444444ULL;
    u64 h3 = ((rx0 * ry3) ^ (rx1 * ry2) ^ (rx2 * ry1) ^ (rx3 * ry0)) & 0x8888888888888888ULL;
    hi = rev64(h0 | h1 | h2 | h3) >> 1u;
}

// Constant-time multiplication in GF(2^128) (Karatsuba + BearSSL 4-slice fallback).
void ghash_mul_sw(u64 h_hi, u64 h_lo, u8 y_bytes[16]) noexcept {
    const u64 x_hi = load_be64(y_bytes);
    const u64 x_lo = load_be64(y_bytes + 8u);

    u64 l0 = 0u, l1 = 0u, r0 = 0u, r1 = 0u, m0 = 0u, m1 = 0u;
    bmul64_sw(x_lo, h_lo, l0, l1);
    bmul64_sw(x_hi, h_hi, r0, r1);
    bmul64_sw(x_lo ^ x_hi, h_lo ^ h_hi, m0, m1);
    m0 ^= l0 ^ r0;
    m1 ^= l1 ^ r1;

    u64 z0 = l0;
    u64 z1 = l1 ^ m0;
    u64 z2 = r0 ^ m1;
    u64 z3 = r1;

    z3 = (z3 << 1u) | (z2 >> 63u);
    z2 = (z2 << 1u) | (z1 >> 63u);
    z1 = (z1 << 1u) | (z0 >> 63u);
    z0 = z0 << 1u;

    z1 ^= (z0 << 63u) ^ (z0 << 62u) ^ (z0 << 57u);
    z2 ^= z0 ^ (z0 >> 1u) ^ (z0 >> 2u) ^ (z0 >> 7u);
    z2 ^= (z1 << 63u) ^ (z1 << 62u) ^ (z1 << 57u);
    z3 ^= z1 ^ (z1 >> 1u) ^ (z1 >> 2u) ^ (z1 >> 7u);

    store_be64(y_bytes, z3);
    store_be64(y_bytes + 8u, z2);
}

void ghash_mul_dispatch(u64 h_hi, u64 h_lo, bool use_hw, u8 y_bytes[16]) noexcept {
#if (defined(__x86_64__) || defined(_M_X64)) || ((defined(__aarch64__) || defined(_M_ARM64)) && (defined(__clang__) || defined(__GNUC__)))
    if (use_hw) {
        ghash_mul_hw(h_hi, h_lo, y_bytes);
        return;
    }
#else
    keel::discard(use_hw);
#endif
    ghash_mul_sw(h_hi, h_lo, y_bytes);
}

void ghash_update(u64 h_hi, u64 h_lo, bool use_hw, u8 acc[16], const u8* data, usize len) noexcept {
    usize off = 0u;
    while (off + 16u <= len) {
        for (usize i = 0u; i < 16u; ++i) acc[i] = as<u8>(acc[i] ^ data[off + i]);
        ghash_mul_dispatch(h_hi, h_lo, use_hw, acc);
        off += 16u;
    }
    if (off < len) {
        const usize rem = len - off;
        for (usize i = 0u; i < rem; ++i) acc[i] = as<u8>(acc[i] ^ data[off + i]);
        ghash_mul_dispatch(h_hi, h_lo, use_hw, acc);
    }
}

void gcm_compute_j0(u64 h_hi, u64 h_lo, bool use_hw, ArrayRef<u8> nonce, u8 j0[16]) noexcept {
    mem_zero(j0, 16u);
    if (nonce.size() == 12u) {
        mem_copy(j0, nonce.data(), 12u);
        j0[15] = 1u;
        return;
    }
    ghash_update(h_hi, h_lo, use_hw, j0, nonce.data(), nonce.size());
    u8 len_blk[16] = {};
    store_be64(len_blk + 8u, as<u64>(nonce.size()) * 8u);
    ghash_update(h_hi, h_lo, use_hw, j0, len_blk, 16u);
}

void gctr_xor(const Aes& aes, const u8 enc_rk[240], usize nr, bool use_hw,
              const u8 icb[16], const u8* in, u8* out, usize len) noexcept {
#if (defined(__x86_64__) || defined(_M_X64)) || ((defined(__aarch64__) || defined(_M_ARM64)) && (defined(__clang__) || defined(__GNUC__)))
    if (use_hw) {
        gctr_xor_hw(enc_rk, nr, icb, in, out, len);
        return;
    }
#else
    keel::discard(enc_rk);
    keel::discard(nr);
    keel::discard(use_hw);
#endif
    StaticArray<u8, 16u> cb{};
    mem_copy(cb.data(), icb, 16u);
    StaticArray<u8, 16u> ks{};
    usize off = 0u;
    while (off < len) {
        aes.encrypt_block(cb, ks);
        inc_be32(cb.data());
        const usize n = (len - off < 16u) ? (len - off) : 16u;
        for (usize i = 0u; i < n; ++i) out[off + i] = as<u8>(in[off + i] ^ ks[i]);
        off += n;
    }
    secure_zero(cb.as_mut_ref());
    secure_zero(ks.as_mut_ref());
}

} // namespace

bool aes_hw_accelerated() noexcept {
    return (detect_aes_cpu_flags() & kCpuAesHwBit) != 0u;
}

bool ghash_hw_accelerated() noexcept {
    return (detect_aes_cpu_flags() & kCpuGhashHwBit) != 0u;
}

Aes::~Aes() noexcept {
    detail::secure_zero_raw(m_rk, sizeof(m_rk));
    detail::secure_zero_raw(m_enc_rk, sizeof(m_enc_rk));
    detail::secure_zero_raw(m_dec_rk, sizeof(m_dec_rk));
    m_rounds = 0u;
    m_use_hw = false;
}

Aes::Aes(Aes&& other) noexcept : m_rounds(other.m_rounds), m_use_hw(other.m_use_hw) {
    mem_copy(m_rk, other.m_rk, sizeof(m_rk));
    mem_copy(m_enc_rk, other.m_enc_rk, sizeof(m_enc_rk));
    mem_copy(m_dec_rk, other.m_dec_rk, sizeof(m_dec_rk));
    detail::secure_zero_raw(other.m_rk, sizeof(other.m_rk));
    detail::secure_zero_raw(other.m_enc_rk, sizeof(other.m_enc_rk));
    detail::secure_zero_raw(other.m_dec_rk, sizeof(other.m_dec_rk));
    other.m_rounds = 0u;
    other.m_use_hw = false;
}

Aes& Aes::operator=(Aes&& other) noexcept {
    if (this != &other) {
        detail::secure_zero_raw(m_rk, sizeof(m_rk));
        detail::secure_zero_raw(m_enc_rk, sizeof(m_enc_rk));
        detail::secure_zero_raw(m_dec_rk, sizeof(m_dec_rk));
        mem_copy(m_rk, other.m_rk, sizeof(m_rk));
        mem_copy(m_enc_rk, other.m_enc_rk, sizeof(m_enc_rk));
        mem_copy(m_dec_rk, other.m_dec_rk, sizeof(m_dec_rk));
        m_rounds = other.m_rounds;
        m_use_hw = other.m_use_hw;
        detail::secure_zero_raw(other.m_rk, sizeof(other.m_rk));
        detail::secure_zero_raw(other.m_enc_rk, sizeof(other.m_enc_rk));
        detail::secure_zero_raw(other.m_dec_rk, sizeof(other.m_dec_rk));
        other.m_rounds = 0u;
        other.m_use_hw = false;
    }
    return *this;
}

Result<Aes> Aes::create(ByteRef key) noexcept {
    Aes aes;
    KEEL_TRY(aes.init(key));
    return aes;
}

Error Aes::init(ByteRef key) noexcept {
    detail::secure_zero_raw(m_rk, sizeof(m_rk));
    detail::secure_zero_raw(m_enc_rk, sizeof(m_enc_rk));
    detail::secure_zero_raw(m_dec_rk, sizeof(m_dec_rk));
    m_rounds = 0u;
    m_use_hw = false;

    usize nk = 0u;
    usize nr = 0u;
    if (key.size() == 16u) {
        nk = 4u;
        nr = 10u;
    } else if (key.size() == 24u) {
        nk = 6u;
        nr = 12u;
    } else if (key.size() == 32u) {
        nk = 8u;
        nr = 14u;
    } else {
        return Error{ErrorCode::InvalidArgument};
    }

    static constexpr u8 kRcon[11] = {
        0x00u, 0x01u, 0x02u, 0x04u, 0x08u, 0x10u, 0x20u, 0x40u, 0x80u, 0x1Bu, 0x36u,
    };

    for (usize i = 0u; i < nk; ++i) m_rk[i] = load_be32(key.data() + 4u * i);

    const usize total_words = 4u * (nr + 1u);
    for (usize i = nk; i < total_words; ++i) {
        u32 temp = m_rk[i - 1u];
        if ((i % nk) == 0u) {
            temp = sub_word(rot_word(temp)) ^ (as<u32>(kRcon[i / nk]) << 24u);
        } else if (nk == 8u && (i % nk) == 4u) {
            temp = sub_word(temp);
        }
        m_rk[i] = m_rk[i - nk] ^ temp;
    }
    m_rounds = nr;

#if (defined(__x86_64__) || defined(_M_X64)) || ((defined(__aarch64__) || defined(_M_ARM64)) && (defined(__clang__) || defined(__GNUC__)))
    if (aes_hw_accelerated()) {
        for (usize i = 0u; i < total_words; ++i) {
            store_be32(m_enc_rk + 4u * i, m_rk[i]);
        }
        aes_prepare_dec_rk_hw(m_enc_rk, m_dec_rk, nr);
        m_use_hw = true;
    }
#endif
    return Error::ok();
}

void Aes::encrypt_block_raw(const u8 in[16], u8 out[16]) const noexcept {
    if (m_rounds == 0u) {
        mem_zero(out, 16u);
        return;
    }
#if (defined(__x86_64__) || defined(_M_X64)) || ((defined(__aarch64__) || defined(_M_ARM64)) && (defined(__clang__) || defined(__GNUC__)))
    if (m_use_hw) {
        aes_encrypt_block_hw(m_enc_rk, m_rounds, in, out);
        return;
    }
#endif
    u8 state[16];
    mem_copy(state, in, 16u);

    add_round_key(state, m_rk);
    for (usize r = 1u; r < m_rounds; ++r) {
        sub_bytes(state);
        shift_rows(state);
        mix_columns(state);
        add_round_key(state, m_rk + 4u * r);
    }
    sub_bytes(state);
    shift_rows(state);
    add_round_key(state, m_rk + 4u * m_rounds);

    mem_copy(out, state, 16u);
    detail::secure_zero_raw(state, sizeof(state));
}

void Aes::decrypt_block_raw(const u8 in[16], u8 out[16]) const noexcept {
    if (m_rounds == 0u) {
        mem_zero(out, 16u);
        return;
    }
#if (defined(__x86_64__) || defined(_M_X64)) || ((defined(__aarch64__) || defined(_M_ARM64)) && (defined(__clang__) || defined(__GNUC__)))
    if (m_use_hw) {
        aes_decrypt_block_hw(m_dec_rk, m_rounds, in, out);
        return;
    }
#endif
    u8 state[16];
    mem_copy(state, in, 16u);

    add_round_key(state, m_rk + 4u * m_rounds);
    for (usize r = m_rounds - 1u; r >= 1u; --r) {
        inv_shift_rows(state);
        inv_sub_bytes(state);
        add_round_key(state, m_rk + 4u * r);
        inv_mix_columns(state);
    }
    inv_shift_rows(state);
    inv_sub_bytes(state);
    add_round_key(state, m_rk);

    mem_copy(out, state, 16u);
    detail::secure_zero_raw(state, sizeof(state));
}

void Aes::encrypt_block(const StaticArray<u8, kAesBlockSize>& in,
                        StaticArray<u8, kAesBlockSize>& out) const noexcept {
    encrypt_block_raw(in.data(), out.data());
}

StaticArray<u8, kAesBlockSize> Aes::encrypt_block(
    const StaticArray<u8, kAesBlockSize>& in) const noexcept {
    StaticArray<u8, kAesBlockSize> out{};
    encrypt_block_raw(in.data(), out.data());
    return out;
}

void Aes::decrypt_block(const StaticArray<u8, kAesBlockSize>& in,
                        StaticArray<u8, kAesBlockSize>& out) const noexcept {
    decrypt_block_raw(in.data(), out.data());
}

StaticArray<u8, kAesBlockSize> Aes::decrypt_block(
    const StaticArray<u8, kAesBlockSize>& in) const noexcept {
    StaticArray<u8, kAesBlockSize> out{};
    decrypt_block_raw(in.data(), out.data());
    return out;
}

Error aes_ctr_xor(ByteRef key, const StaticArray<u8, kAesBlockSize>& iv,
                  ByteRef in, MutByteRef out) noexcept {
    if (in.size() != out.size()) return Error{ErrorCode::InvalidArgument};
    Aes aes;
    KEEL_TRY(aes.init(key));

    u8 ctr[16];
    mem_copy(ctr, iv.data(), 16u);
    u8 ks[16];
    usize off = 0u;
    while (off < in.size()) {
        aes.encrypt_block_raw(ctr, ks);
        inc_be128(ctr);
        const usize n = (in.size() - off < 16u) ? (in.size() - off) : 16u;
        for (usize i = 0u; i < n; ++i) out[off + i] = as<u8>(in[off + i] ^ ks[i]);
        off += n;
    }
    detail::secure_zero_raw(ctr, sizeof(ctr));
    detail::secure_zero_raw(ks, sizeof(ks));
    return Error::ok();
}

Error aes_cbc_encrypt_blocks(ByteRef key, const StaticArray<u8, kAesBlockSize>& iv,
                             ByteRef in, MutByteRef out) noexcept {
    if ((in.size() % 16u) != 0u || in.size() != out.size()) return Error{ErrorCode::InvalidArgument};
    Aes aes;
    KEEL_TRY(aes.init(key));

    u8 prev[16];
    mem_copy(prev, iv.data(), 16u);
    u8 blk[16];
    for (usize off = 0u; off < in.size(); off += 16u) {
        for (usize i = 0u; i < 16u; ++i) blk[i] = as<u8>(in[off + i] ^ prev[i]);
        aes.encrypt_block_raw(blk, out.data() + off);
        mem_copy(prev, out.data() + off, 16u);
    }
    detail::secure_zero_raw(prev, sizeof(prev));
    detail::secure_zero_raw(blk, sizeof(blk));
    return Error::ok();
}

Error aes_cbc_decrypt_blocks(ByteRef key, const StaticArray<u8, kAesBlockSize>& iv,
                             ByteRef in, MutByteRef out) noexcept {
    if ((in.size() % 16u) != 0u || in.size() != out.size()) return Error{ErrorCode::InvalidArgument};
    Aes aes;
    KEEL_TRY(aes.init(key));

    u8 prev[16];
    mem_copy(prev, iv.data(), 16u);
    u8 cur[16];
    u8 dec[16];
    for (usize off = 0u; off < in.size(); off += 16u) {
        mem_copy(cur, in.data() + off, 16u);
        aes.decrypt_block_raw(cur, dec);
        for (usize i = 0u; i < 16u; ++i) out[off + i] = as<u8>(dec[i] ^ prev[i]);
        mem_copy(prev, cur, 16u);
    }
    detail::secure_zero_raw(prev, sizeof(prev));
    detail::secure_zero_raw(cur, sizeof(cur));
    detail::secure_zero_raw(dec, sizeof(dec));
    return Error::ok();
}

Result<Array<u8>> aes_cbc_encrypt(ByteRef key, const StaticArray<u8, kAesBlockSize>& iv,
                                  ByteRef plaintext, Allocator* alloc) {
    Aes aes;
    KEEL_TRY(aes.init(key));

    const usize pad_len = 16u - (plaintext.size() % 16u);
    const usize total = plaintext.size() + pad_len;
    Array<u8> out(total, u8{0u}, alloc);

    u8 prev[16];
    mem_copy(prev, iv.data(), 16u);
    u8 blk[16];
    usize off = 0u;
    while (off + 16u <= plaintext.size()) {
        for (usize i = 0u; i < 16u; ++i) blk[i] = as<u8>(plaintext[off + i] ^ prev[i]);
        aes.encrypt_block_raw(blk, out.data() + off);
        mem_copy(prev, out.data() + off, 16u);
        off += 16u;
    }
    const usize rem = plaintext.size() - off;
    for (usize i = 0u; i < rem; ++i) blk[i] = as<u8>(plaintext[off + i] ^ prev[i]);
    for (usize i = rem; i < 16u; ++i) blk[i] = as<u8>(as<u8>(pad_len) ^ prev[i]);
    aes.encrypt_block_raw(blk, out.data() + off);

    detail::secure_zero_raw(prev, sizeof(prev));
    detail::secure_zero_raw(blk, sizeof(blk));
    return out;
}

Result<Array<u8>> aes_cbc_decrypt(ByteRef key, const StaticArray<u8, kAesBlockSize>& iv,
                                  ByteRef ciphertext, Allocator* alloc) {
    if (ciphertext.empty() || (ciphertext.size() % 16u) != 0u) {
        return Error{ErrorCode::InvalidArgument};
    }
    Array<u8> out(ciphertext.size(), u8{0u}, alloc);
    const Error err = aes_cbc_decrypt_blocks(key, iv, ciphertext, out.as_mut_ref());
    if (!err.is_ok()) {
        secure_zero(out.as_mut_ref());
        return err;
    }

    // Constant-time PKCS#7 padding check over the final 16-byte block.
    const u8* last = out.data() + (out.size() - 16u);
    const u32 pad = as<u32>(last[15]);
    u32 bad = 0u;
    bad |= ((pad - 1u) >> 4u);
    for (u32 i = 0u; i < 16u; ++i) {
        const u32 in_pad = (i >= (16u - pad)) ? 1u : 0u;
        const u32 mask = 0u - in_pad;
        bad |= (as<u32>(last[i]) ^ pad) & mask;
    }
    if (bad != 0u || pad == 0u || pad > 16u || as<usize>(pad) > out.size()) {
        secure_zero(out.as_mut_ref());
        return Error{ErrorCode::VerificationFailed};
    }
    out.resize(out.size() - as<usize>(pad));
    return out;
}

// ---------------------------------------------------------------------------
// Reusable zero-allocation AesGcm implementation
// ---------------------------------------------------------------------------
AesGcm::~AesGcm() noexcept {
    detail::secure_zero_raw(m_h, sizeof(m_h));
    m_h_hi = 0u;
    m_h_lo = 0u;
    m_use_hw_ghash = false;
}

AesGcm::AesGcm(AesGcm&& other) noexcept
    : m_aes(keel::move(other.m_aes)),
      m_h_hi(other.m_h_hi),
      m_h_lo(other.m_h_lo),
      m_use_hw_ghash(other.m_use_hw_ghash) {
    mem_copy(m_h, other.m_h, sizeof(m_h));
    detail::secure_zero_raw(other.m_h, sizeof(other.m_h));
    other.m_h_hi = 0u;
    other.m_h_lo = 0u;
    other.m_use_hw_ghash = false;
}

AesGcm& AesGcm::operator=(AesGcm&& other) noexcept {
    if (this != &other) {
        detail::secure_zero_raw(m_h, sizeof(m_h));
        m_aes = keel::move(other.m_aes);
        mem_copy(m_h, other.m_h, sizeof(m_h));
        m_h_hi = other.m_h_hi;
        m_h_lo = other.m_h_lo;
        m_use_hw_ghash = other.m_use_hw_ghash;
        detail::secure_zero_raw(other.m_h, sizeof(other.m_h));
        other.m_h_hi = 0u;
        other.m_h_lo = 0u;
        other.m_use_hw_ghash = false;
    }
    return *this;
}

Result<AesGcm> AesGcm::create(ByteRef key) noexcept {
    AesGcm gcm;
    KEEL_TRY(gcm.init(key));
    return gcm;
}

Error AesGcm::init(ByteRef key) noexcept {
    detail::secure_zero_raw(m_h, sizeof(m_h));
    m_h_hi = 0u;
    m_h_lo = 0u;
    m_use_hw_ghash = false;
    KEEL_TRY(m_aes.init(key));
    mem_zero(m_h, sizeof(m_h));
    m_aes.encrypt_block_raw(m_h, m_h);
    m_h_hi = load_be64(m_h);
    m_h_lo = load_be64(m_h + 8u);
    m_use_hw_ghash = ghash_hw_accelerated();
    return Error::ok();
}

Error AesGcm::encrypt(ByteRef nonce, ByteRef aad,
                      ByteRef plaintext, MutByteRef ciphertext,
                      StaticArray<u8, kAesGcmTagSize>& tag_out) const noexcept {
    if (!m_aes.valid() || nonce.empty() || plaintext.size() != ciphertext.size()) {
        return Error{ErrorCode::InvalidArgument};
    }

    u8 j0[16];
    gcm_compute_j0(m_h_hi, m_h_lo, m_use_hw_ghash, nonce, j0);

    u8 icb[16];
    mem_copy(icb, j0, 16u);
    inc_be32(icb);
    gctr_xor(m_aes, m_aes.m_enc_rk, m_aes.m_rounds, m_aes.m_use_hw,
             icb, plaintext.data(), ciphertext.data(), plaintext.size());

    u8 s[16] = {};
    ghash_update(m_h_hi, m_h_lo, m_use_hw_ghash, s, aad.data(), aad.size());
    ghash_update(m_h_hi, m_h_lo, m_use_hw_ghash, s, ciphertext.data(), ciphertext.size());
    u8 lens[16];
    store_be64(lens, as<u64>(aad.size()) * 8u);
    store_be64(lens + 8u, as<u64>(ciphertext.size()) * 8u);
    ghash_update(m_h_hi, m_h_lo, m_use_hw_ghash, s, lens, 16u);

    u8 ej0[16];
    m_aes.encrypt_block_raw(j0, ej0);
    for (usize i = 0u; i < 16u; ++i) tag_out[i] = as<u8>(s[i] ^ ej0[i]);

    detail::secure_zero_raw(j0, sizeof(j0));
    detail::secure_zero_raw(icb, sizeof(icb));
    detail::secure_zero_raw(s, sizeof(s));
    detail::secure_zero_raw(ej0, sizeof(ej0));
    return Error::ok();
}

Error AesGcm::decrypt(ByteRef nonce, ByteRef aad,
                      ByteRef ciphertext, const StaticArray<u8, kAesGcmTagSize>& tag,
                      MutByteRef plaintext) const noexcept {
    if (!m_aes.valid() || nonce.empty() || ciphertext.size() != plaintext.size()) {
        return Error{ErrorCode::InvalidArgument};
    }

    u8 j0[16];
    gcm_compute_j0(m_h_hi, m_h_lo, m_use_hw_ghash, nonce, j0);

    u8 s[16] = {};
    ghash_update(m_h_hi, m_h_lo, m_use_hw_ghash, s, aad.data(), aad.size());
    ghash_update(m_h_hi, m_h_lo, m_use_hw_ghash, s, ciphertext.data(), ciphertext.size());
    u8 lens[16];
    store_be64(lens, as<u64>(aad.size()) * 8u);
    store_be64(lens + 8u, as<u64>(ciphertext.size()) * 8u);
    ghash_update(m_h_hi, m_h_lo, m_use_hw_ghash, s, lens, 16u);

    u8 ej0[16];
    m_aes.encrypt_block_raw(j0, ej0);
    u8 expected_tag[16];
    for (usize i = 0u; i < 16u; ++i) expected_tag[i] = as<u8>(s[i] ^ ej0[i]);

    const bool ok = ct_equal(ByteRef(expected_tag, 16u), tag.as_ref());
    if (ok) {
        u8 icb[16];
        mem_copy(icb, j0, 16u);
        inc_be32(icb);
        gctr_xor(m_aes, m_aes.m_enc_rk, m_aes.m_rounds, m_aes.m_use_hw,
                 icb, ciphertext.data(), plaintext.data(), ciphertext.size());
        detail::secure_zero_raw(icb, sizeof(icb));
    } else if (!plaintext.empty()) {
        secure_zero(plaintext);
    }

    detail::secure_zero_raw(j0, sizeof(j0));
    detail::secure_zero_raw(s, sizeof(s));
    detail::secure_zero_raw(ej0, sizeof(ej0));
    detail::secure_zero_raw(expected_tag, sizeof(expected_tag));
    return ok ? Error::ok() : Error{ErrorCode::VerificationFailed};
}

Error aes_gcm_encrypt(ByteRef key, ByteRef nonce, ByteRef aad,
                      ByteRef plaintext, MutByteRef ciphertext,
                      StaticArray<u8, kAesGcmTagSize>& tag_out) noexcept {
    AesGcm gcm;
    KEEL_TRY(gcm.init(key));
    return gcm.encrypt(nonce, aad, plaintext, ciphertext, tag_out);
}

Error aes_gcm_decrypt(ByteRef key, ByteRef nonce, ByteRef aad,
                      ByteRef ciphertext, const StaticArray<u8, kAesGcmTagSize>& tag,
                      MutByteRef plaintext) noexcept {
    AesGcm gcm;
    KEEL_TRY(gcm.init(key));
    return gcm.decrypt(nonce, aad, ciphertext, tag, plaintext);
}

} // namespace keel::crypto
