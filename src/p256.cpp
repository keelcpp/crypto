#include "keel/crypto/p256.h"

#include "keel/crypto/ct.h"
#include "keel/crypto/digest.h"
#include "keel/crypto/hmac.h"
#include "keel/memory.h"
#include "keel/os_random.h"

namespace keel::crypto {

namespace {

// ---------------------------------------------------------------------------
// Portable 64x64 -> 128-bit unsigned multiplication (zero raw ints / __int128)
// ---------------------------------------------------------------------------
inline void mulu64(u64 a, u64 b, u64& lo, u64& hi) noexcept {
    constexpr u64 kMask32 = 0xFFFFFFFFULL;
    const u64 a_lo = a & kMask32;
    const u64 a_hi = a >> 32u;
    const u64 b_lo = b & kMask32;
    const u64 b_hi = b >> 32u;

    const u64 ll = a_lo * b_lo;
    const u64 lh = a_lo * b_hi;
    const u64 hl = a_hi * b_lo;
    const u64 hh = a_hi * b_hi;

    const u64 mid = lh + hl;
    const u64 mid_carry = (mid < lh) ? 1ULL : 0ULL;
    const u64 res_lo = ll + (mid << 32u);
    const u64 lo_carry = (res_lo < ll) ? 1ULL : 0ULL;
    lo = res_lo;
    hi = hh + (mid >> 32u) + (mid_carry << 32u) + lo_carry;
}

inline void addc64(u64 a, u64 b, u64 carry_in, u64& out, u64& carry_out) noexcept {
    const u64 s1 = a + b;
    const u64 c1 = (s1 < a) ? 1ULL : 0ULL;
    const u64 s2 = s1 + carry_in;
    const u64 c2 = (s2 < s1) ? 1ULL : 0ULL;
    out = s2;
    carry_out = c1 + c2;
}

inline void subb64(u64 a, u64 b, u64 borrow_in, u64& out, u64& borrow_out) noexcept {
    const u64 d1 = a - b;
    const u64 b1 = (a < b) ? 1ULL : 0ULL;
    const u64 d2 = d1 - borrow_in;
    const u64 b2 = (d1 < borrow_in) ? 1ULL : 0ULL;
    out = d2;
    borrow_out = b1 + b2;
}

struct U256 {
    u64 v[4] = {};
};

constexpr U256 kP = {{
    0xFFFFFFFFFFFFFFFFULL, 0x00000000FFFFFFFFULL, 0x0000000000000000ULL, 0xFFFFFFFF00000001ULL
}};
// -p^{-1} mod 2^64 == 1
constexpr u64 kPNinv = 1ULL;
// R = 2^256 mod p
constexpr U256 kPR1 = {{
    0x0000000000000001ULL, 0xFFFFFFFF00000000ULL, 0xFFFFFFFFFFFFFFFFULL, 0x00000000FFFFFFFEULL
}};
// R^2 = 2^512 mod p
constexpr U256 kPR2 = {{
    0x0000000000000003ULL, 0xFFFFFFFBFFFFFFFFULL, 0xFFFFFFFFFFFFFFFEULL, 0x00000004FFFFFFFDULL
}};
// Curve parameter b in normal form (a = -3 mod p)
constexpr U256 kCurveB = {{
    0x3BCE3C3E27D2604BULL, 0x651D06B0CC53B0F6ULL, 0xB3EBBD55769886BCULL, 0x5AC635D8AA3A93E7ULL
}};
// Base point G in normal form
constexpr U256 kGx = {{
    0xF4A13945D898C296ULL, 0x77037D812DEB33A0ULL, 0xF8BCE6E563A440F2ULL, 0x6B17D1F2E12C4247ULL
}};
constexpr U256 kGy = {{
    0xCBB6406837BF51F5ULL, 0x2BCE33576B315ECEULL, 0x8EE7EB4A7C0F9E16ULL, 0x4FE342E2FE1A7F9BULL
}};
// Group order n
constexpr U256 kN = {{
    0xF3B9CAC2FC632551ULL, 0xBCE6FAADA7179E84ULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFF00000000ULL
}};
// n / 2 (for low-S normalization)
constexpr U256 kNHalf = {{
    0x79DCE5617E3192A8ULL, 0xDE737D56D38BCF42ULL, 0x7FFFFFFFFFFFFFFFULL, 0x7FFFFFFF80000000ULL
}};

constexpr u64 compute_neg_inv64(u64 m0) noexcept {
    u64 inv = 1ULL;
    for (u32 i = 0u; i < 6u; ++i) {
        inv *= 2ULL - m0 * inv;
    }
    return 0ULL - inv;
}

constexpr u64 kNNinv = compute_neg_inv64(kN.v[0]);

// R^2 mod n = 2^512 mod n
constexpr U256 kNR2 = {{
    0x83244C95BE79EEA2ULL, 0x4699799C49BD6FA6ULL, 0x2845B2392B6BEC59ULL, 0x66E12D94F3D95620ULL
}};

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

[[nodiscard]] U256 u256_from_be(const u8 b[32]) noexcept {
    U256 out{};
    out.v[3] = load_be64(b + 0u);
    out.v[2] = load_be64(b + 8u);
    out.v[1] = load_be64(b + 16u);
    out.v[0] = load_be64(b + 24u);
    return out;
}

void u256_to_be(const U256& a, u8 out[32]) noexcept {
    store_be64(out + 0u, a.v[3]);
    store_be64(out + 8u, a.v[2]);
    store_be64(out + 16u, a.v[1]);
    store_be64(out + 24u, a.v[0]);
}

[[nodiscard]] u64 u256_is_zero_mask(const U256& a) noexcept {
    const u64 x = a.v[0] | a.v[1] | a.v[2] | a.v[3];
    const u64 nz = (x | (0ULL - x)) >> 63u;
    return nz - 1ULL; // all-ones if zero, 0 otherwise
}

[[nodiscard]] bool u256_is_zero(const U256& a) noexcept {
    return (a.v[0] | a.v[1] | a.v[2] | a.v[3]) == 0ULL;
}

[[nodiscard]] u64 u256_eq_mask(const U256& a, const U256& b) noexcept {
    const u64 x = (a.v[0] ^ b.v[0]) | (a.v[1] ^ b.v[1]) | (a.v[2] ^ b.v[2]) | (a.v[3] ^ b.v[3]);
    const u64 nz = (x | (0ULL - x)) >> 63u;
    return nz - 1ULL;
}

[[nodiscard]] bool u256_eq(const U256& a, const U256& b) noexcept {
    return u256_eq_mask(a, b) != 0ULL;
}

[[nodiscard]] bool u256_lt(const U256& a, const U256& b) noexcept {
    u64 d = 0u, br = 0u;
    subb64(a.v[0], b.v[0], 0u, d, br);
    subb64(a.v[1], b.v[1], br, d, br);
    subb64(a.v[2], b.v[2], br, d, br);
    subb64(a.v[3], b.v[3], br, d, br);
    return br != 0u;
}

[[nodiscard]] u64 u256_test_bit(const U256& a, usize bit) noexcept {
    return (a.v[bit >> 6u] >> (bit & 63u)) & 1ULL;
}

void u256_cmov(U256& dst, const U256& src, u64 cond) noexcept {
    const u64 mask = 0ULL - (cond & 1ULL);
    for (usize i = 0u; i < 4u; ++i) {
        dst.v[i] ^= mask & (dst.v[i] ^ src.v[i]);
    }
}

void u256_cond_sub(U256& a, const U256& mod, u64 extra_hi = 0u) noexcept {
    U256 t{};
    u64 br = 0u;
    subb64(a.v[0], mod.v[0], 0u, t.v[0], br);
    subb64(a.v[1], mod.v[1], br, t.v[1], br);
    subb64(a.v[2], mod.v[2], br, t.v[2], br);
    subb64(a.v[3], mod.v[3], br, t.v[3], br);
    const u64 take = (extra_hi >= br) ? 1ULL : 0ULL;
    u256_cmov(a, t, take);
}

[[nodiscard]] U256 mod_add(const U256& a, const U256& b, const U256& mod) noexcept {
    U256 r{};
    u64 c = 0u;
    addc64(a.v[0], b.v[0], 0u, r.v[0], c);
    addc64(a.v[1], b.v[1], c, r.v[1], c);
    addc64(a.v[2], b.v[2], c, r.v[2], c);
    addc64(a.v[3], b.v[3], c, r.v[3], c);
    u256_cond_sub(r, mod, c);
    return r;
}

[[nodiscard]] U256 mod_sub(const U256& a, const U256& b, const U256& mod) noexcept {
    U256 r{};
    u64 br = 0u;
    subb64(a.v[0], b.v[0], 0u, r.v[0], br);
    subb64(a.v[1], b.v[1], br, r.v[1], br);
    subb64(a.v[2], b.v[2], br, r.v[2], br);
    subb64(a.v[3], b.v[3], br, r.v[3], br);
    const u64 mask = 0ULL - br;
    u64 c = 0u;
    addc64(r.v[0], mod.v[0] & mask, 0u, r.v[0], c);
    addc64(r.v[1], mod.v[1] & mask, c, r.v[1], c);
    addc64(r.v[2], mod.v[2] & mask, c, r.v[2], c);
    addc64(r.v[3], mod.v[3] & mask, c, r.v[3], c);
    return r;
}

// CIOS Montgomery multiplication: returns a * b * R^{-1} mod mod.
[[nodiscard]] U256 mont_mul(const U256& a, const U256& b, const U256& mod, u64 ninv) noexcept {
    u64 t[5] = {};
    for (usize i = 0u; i < 4u; ++i) {
        u64 c = 0u;
        for (usize j = 0u; j < 4u; ++j) {
            u64 lo = 0u, hi = 0u;
            mulu64(a.v[j], b.v[i], lo, hi);
            u64 c1 = 0u, c2 = 0u;
            addc64(t[j], lo, 0u, t[j], c1);
            addc64(t[j], c, 0u, t[j], c2);
            c = hi + c1 + c2;
        }
        u64 c_top = 0u;
        addc64(t[4], c, 0u, t[4], c_top);
        const u64 m = t[0] * ninv;
        u64 cm = 0u;
        {
            u64 lo = 0u, hi = 0u;
            mulu64(m, mod.v[0], lo, hi);
            u64 tmp = 0u, c1 = 0u;
            addc64(t[0], lo, 0u, tmp, c1);
            cm = hi + c1;
        }
        for (usize j = 1u; j < 4u; ++j) {
            u64 lo = 0u, hi = 0u;
            mulu64(m, mod.v[j], lo, hi);
            u64 s = 0u, c1 = 0u, c2 = 0u;
            addc64(t[j], lo, 0u, s, c1);
            addc64(s, cm, 0u, t[j - 1u], c2);
            cm = hi + c1 + c2;
        }
        u64 c_last = 0u;
        addc64(t[4], cm, 0u, t[3], c_last);
        t[4] = c_top + c_last;
    }
    U256 out = {{t[0], t[1], t[2], t[3]}};
    u256_cond_sub(out, mod, t[4]);
    return out;
}

// Field operations modulo p (Montgomery domain).
[[nodiscard]] inline U256 fp_add(const U256& a, const U256& b) noexcept { return mod_add(a, b, kP); }
[[nodiscard]] inline U256 fp_sub(const U256& a, const U256& b) noexcept { return mod_sub(a, b, kP); }
[[nodiscard]] inline U256 fp_mul(const U256& a, const U256& b) noexcept { return mont_mul(a, b, kP, kPNinv); }
[[nodiscard]] inline U256 fp_sqr(const U256& a) noexcept { return mont_mul(a, a, kP, kPNinv); }
[[nodiscard]] inline U256 fp_to_mont(const U256& a) noexcept { return fp_mul(a, kPR2); }
[[nodiscard]] inline U256 fp_from_mont(const U256& a) noexcept {
    constexpr U256 kOne = {{1ULL, 0ULL, 0ULL, 0ULL}};
    return fp_mul(a, kOne);
}

[[nodiscard]] U256 mod_pow_ct(const U256& base_m, const U256& exp, const U256& mod,
                              const U256& one_m, u64 ninv) noexcept {
    U256 acc = one_m;
    for (usize i = 256u; i-- > 0u;) {
        acc = mont_mul(acc, acc, mod, ninv);
        const U256 prod = mont_mul(acc, base_m, mod, ninv);
        u256_cmov(acc, prod, u256_test_bit(exp, i));
    }
    return acc;
}

// p - 2
constexpr U256 kPM2 = {{
    0xFFFFFFFFFFFFFFFDULL, 0x00000000FFFFFFFFULL, 0x0000000000000000ULL, 0xFFFFFFFF00000001ULL
}};
// n - 2
constexpr U256 kNM2 = {{
    0xF3B9CAC2FC63254FULL, 0xBCE6FAADA7179E84ULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFF00000000ULL
}};

[[nodiscard]] U256 fp_inv(const U256& a_m) noexcept {
    return mod_pow_ct(a_m, kPM2, kP, kPR1, kPNinv);
}

// Scalar operations modulo n (Montgomery domain).
[[nodiscard]] inline U256 fn_add(const U256& a, const U256& b) noexcept { return mod_add(a, b, kN); }
[[nodiscard]] inline U256 fn_mul(const U256& a, const U256& b) noexcept { return mont_mul(a, b, kN, kNNinv); }
[[nodiscard]] inline U256 fn_to_mont(const U256& a) noexcept { return fn_mul(a, kNR2); }
[[nodiscard]] inline U256 fn_from_mont(const U256& a) noexcept {
    constexpr U256 kOne = {{1ULL, 0ULL, 0ULL, 0ULL}};
    return fn_mul(a, kOne);
}
[[nodiscard]] U256 fn_inv(const U256& a_m) noexcept {
    constexpr U256 kOne = {{1ULL, 0ULL, 0ULL, 0ULL}};
    const U256 nr1 = fn_to_mont(kOne);
    return mod_pow_ct(a_m, kNM2, kN, nr1, kNNinv);
}

// ---------------------------------------------------------------------------
// Jacobian projective coordinates (a = -3) in Montgomery domain
// ---------------------------------------------------------------------------
struct JacPoint {
    U256 x{};
    U256 y{};
    U256 z{}; // z == 0 represents point at infinity
};

struct AffPoint {
    U256 x{};
    U256 y{};
};

void jac_cmov(JacPoint& dst, const JacPoint& src, u64 cond) noexcept {
    u256_cmov(dst.x, src.x, cond);
    u256_cmov(dst.y, src.y, cond);
    u256_cmov(dst.z, src.z, cond);
}

// Constant-time complete Jacobian doubling for a = -3 (handles infinity: z_out = 0).
[[nodiscard]] JacPoint jac_double(const JacPoint& p) noexcept {
    const U256 z2 = fp_sqr(p.z);
    const U256 delta = fp_sub(p.x, z2);
    const U256 gamma = fp_add(p.x, z2);
    const U256 dg = fp_mul(delta, gamma);
    const U256 alpha = fp_add(fp_add(dg, dg), dg); // 3 * (X - Z^2) * (X + Z^2)

    const U256 y2 = fp_sqr(p.y);
    const U256 xy2 = fp_mul(p.x, y2);
    const U256 beta = fp_add(fp_add(xy2, xy2), fp_add(xy2, xy2)); // 4 * X * Y^2
    const U256 beta2 = fp_add(beta, beta);

    JacPoint r{};
    r.x = fp_sub(fp_sqr(alpha), beta2);
    const U256 y4 = fp_sqr(y2);
    const U256 y4_2 = fp_add(y4, y4);
    const U256 y4_4 = fp_add(y4_2, y4_2);
    const U256 y4_8 = fp_add(y4_4, y4_4);
    r.y = fp_sub(fp_mul(alpha, fp_sub(beta, r.x)), y4_8);
    const U256 yz = fp_mul(p.y, p.z);
    r.z = fp_add(yz, yz);
    return r;
}

// Constant-time Jacobian addition with affine point q (handles infinity and p == +-q).
[[nodiscard]] JacPoint jac_add_affine(const JacPoint& p, const AffPoint& q) noexcept {
    const u64 p_inf = u256_is_zero_mask(p.z);
    const U256 z1z1 = fp_sqr(p.z);
    const U256 u2 = fp_mul(q.x, z1z1);
    const U256 s2 = fp_mul(q.y, fp_mul(p.z, z1z1));
    const U256 h = fp_sub(u2, p.x);
    const U256 rr = fp_sub(s2, p.y);

    const u64 h_zero = u256_is_zero_mask(h);
    const u64 r_zero = u256_is_zero_mask(rr);

    const U256 hh = fp_sqr(h);
    const U256 hhh = fp_mul(h, hh);
    const U256 v = fp_mul(p.x, hh);

    JacPoint add_res{};
    add_res.x = fp_sub(fp_sub(fp_sqr(rr), hhh), fp_add(v, v));
    add_res.y = fp_sub(fp_mul(rr, fp_sub(v, add_res.x)), fp_mul(p.y, hhh));
    add_res.z = fp_mul(p.z, h);

    // If p == q (h == 0 && rr == 0) use doubling; if p == -q (h == 0 && rr != 0) return infinity.
    const JacPoint dbl_res = jac_double(p);
    const JacPoint inf_res{};
    const JacPoint q_jac{q.x, q.y, kPR1};

    jac_cmov(add_res, inf_res, h_zero & ~r_zero);
    jac_cmov(add_res, dbl_res, h_zero & r_zero);
    jac_cmov(add_res, q_jac, p_inf);
    return add_res;
}

// Constant-time scalar multiplication k * Q.
[[nodiscard]] JacPoint jac_mul_ct(const AffPoint& q_mont, const U256& k) noexcept {
    JacPoint acc{};
    for (usize i = 256u; i-- > 0u;) {
        acc = jac_double(acc);
        const JacPoint added = jac_add_affine(acc, q_mont);
        jac_cmov(acc, added, u256_test_bit(k, i));
    }
    return acc;
}

[[nodiscard]] bool jac_to_affine(const JacPoint& p, AffPoint& out_norm) noexcept {
    if (u256_is_zero(p.z)) return false;
    const U256 zinv = fp_inv(p.z);
    const U256 zinv2 = fp_sqr(zinv);
    const U256 zinv3 = fp_mul(zinv2, zinv);
    out_norm.x = fp_from_mont(fp_mul(p.x, zinv2));
    out_norm.y = fp_from_mont(fp_mul(p.y, zinv3));
    return true;
}

void encode_pub_uncompressed(const AffPoint& p_norm, StaticArray<u8, kP256PublicKeySize>& out) noexcept {
    out[0] = 0x04u;
    u256_to_be(p_norm.x, out.data() + 1u);
    u256_to_be(p_norm.y, out.data() + 33u);
}

[[nodiscard]] bool decode_and_validate_pub(ByteRef pub, AffPoint& out_mont) noexcept {
    if (pub.size() != kP256PublicKeySize || pub[0] != 0x04u) return false;
    const U256 x = u256_from_be(pub.data() + 1u);
    const U256 y = u256_from_be(pub.data() + 33u);
    if (!u256_lt(x, kP) || !u256_lt(y, kP)) return false;

    const U256 xm = fp_to_mont(x);
    const U256 ym = fp_to_mont(y);
    const U256 bm = fp_to_mont(kCurveB);
    // Check y^2 == x^3 - 3x + b (mod p).
    const U256 lhs = fp_sqr(ym);
    const U256 x2 = fp_sqr(xm);
    const U256 x3 = fp_mul(x2, xm);
    const U256 x_3 = fp_add(fp_add(xm, xm), xm);
    const U256 rhs = fp_add(fp_sub(x3, x_3), bm);
    if (!u256_eq(lhs, rhs)) return false;

    out_mont.x = xm;
    out_mont.y = ym;
    return true;
}

[[nodiscard]] U256 bits2int_reduce_n(ByteRef digest) noexcept {
    u8 buf[32] = {};
    if (digest.size() >= 32u) {
        mem_copy(buf, digest.data(), 32u);
    } else if (!digest.empty()) {
        mem_copy(buf + (32u - digest.size()), digest.data(), digest.size());
    }
    U256 z = u256_from_be(buf);
    u256_cond_sub(z, kN, 0u);
    return z;
}

[[nodiscard]] bool is_valid_scalar(const U256& s) noexcept {
    return !u256_is_zero(s) && u256_lt(s, kN);
}

inline void hmac_sha256_into(const u8 key[32], ByteRef msg, u8 out[32]) noexcept {
    Hmac h(DigestAlgorithm::Sha256, ByteRef(key, 32u));
    h.update(msg);
    keel::discard(h.finalize_into(MutByteRef(out, 32u)));
}

// RFC 6979 deterministic k generation using HMAC-SHA256.
[[nodiscard]] U256 rfc6979_generate_k(const StaticArray<u8, 32>& priv_be, const U256& z_reduced) noexcept {
    u8 h1[32];
    u256_to_be(z_reduced, h1);

    u8 v[32];
    u8 k[32];
    mem_set(v, 0x01u, sizeof(v));
    mem_zero(k, sizeof(k));

    u8 buf[32 + 1 + 32 + 32];
    mem_copy(buf, v, 32u);
    buf[32] = 0x00u;
    mem_copy(buf + 33u, priv_be.data(), 32u);
    mem_copy(buf + 65u, h1, 32u);
    hmac_sha256_into(k, ByteRef(buf, sizeof(buf)), k);
    hmac_sha256_into(k, ByteRef(v, 32u), v);

    mem_copy(buf, v, 32u);
    buf[32] = 0x01u;
    mem_copy(buf + 33u, priv_be.data(), 32u);
    mem_copy(buf + 65u, h1, 32u);
    hmac_sha256_into(k, ByteRef(buf, sizeof(buf)), k);
    hmac_sha256_into(k, ByteRef(v, 32u), v);

    U256 cand{};
    for (u32 attempt = 0u; attempt < 64u; ++attempt) {
        hmac_sha256_into(k, ByteRef(v, 32u), v);
        cand = u256_from_be(v);
        if (is_valid_scalar(cand)) {
            break;
        }
        u8 retry_buf[33];
        mem_copy(retry_buf, v, 32u);
        retry_buf[32] = 0x00u;
        hmac_sha256_into(k, ByteRef(retry_buf, sizeof(retry_buf)), k);
        hmac_sha256_into(k, ByteRef(v, 32u), v);
    }

    detail::secure_zero_raw(h1, sizeof(h1));
    detail::secure_zero_raw(v, sizeof(v));
    detail::secure_zero_raw(k, sizeof(k));
    detail::secure_zero_raw(buf, sizeof(buf));
    return cand;
}

} // namespace

P256KeyPair::~P256KeyPair() noexcept {
    secure_zero(secret_key.as_mut_ref());
}

P256KeyPair::P256KeyPair(P256KeyPair&& other) noexcept
    : secret_key(other.secret_key), public_key(other.public_key) {
    secure_zero(other.secret_key.as_mut_ref());
    other.public_key.fill(0u);
}

P256KeyPair& P256KeyPair::operator=(P256KeyPair&& other) noexcept {
    if (this != &other) {
        secure_zero(secret_key.as_mut_ref());
        secret_key = other.secret_key;
        public_key = other.public_key;
        secure_zero(other.secret_key.as_mut_ref());
        other.public_key.fill(0u);
    }
    return *this;
}

Result<P256KeyPair> generate_p256_keypair() noexcept {
    P256KeyPair kp{};
    for (u32 attempt = 0u; attempt < 64u; ++attempt) {
        KEEL_TRY(os_random_bytes(kp.secret_key.as_mut_ref()));
        const U256 d = u256_from_be(kp.secret_key.data());
        if (is_valid_scalar(d)) {
            KEEL_TRY(p256_public_key(kp.secret_key, kp.public_key));
            return kp;
        }
    }
    secure_zero(kp.secret_key.as_mut_ref());
    return Error{ErrorCode::IoError};
}

Error p256_public_key(const StaticArray<u8, kP256ScalarSize>& secret_key,
                      StaticArray<u8, kP256PublicKeySize>& public_out) noexcept {
    const U256 d = u256_from_be(secret_key.data());
    if (!is_valid_scalar(d)) return Error{ErrorCode::InvalidArgument};
    const AffPoint g_mont{fp_to_mont(kGx), fp_to_mont(kGy)};
    const JacPoint res = jac_mul_ct(g_mont, d);
    AffPoint out_norm{};
    if (!jac_to_affine(res, out_norm)) return Error{ErrorCode::VerificationFailed};
    encode_pub_uncompressed(out_norm, public_out);
    return Error::ok();
}

Error p256_ecdh(const StaticArray<u8, kP256ScalarSize>& secret_key,
                ByteRef peer_public,
                StaticArray<u8, kP256ScalarSize>& shared_x_out) noexcept {
    const U256 d = u256_from_be(secret_key.data());
    if (!is_valid_scalar(d)) return Error{ErrorCode::InvalidArgument};
    AffPoint peer_mont{};
    if (!decode_and_validate_pub(peer_public, peer_mont)) {
        return Error{ErrorCode::VerificationFailed};
    }
    const JacPoint res = jac_mul_ct(peer_mont, d);
    AffPoint out_norm{};
    if (!jac_to_affine(res, out_norm)) {
        return Error{ErrorCode::VerificationFailed};
    }
    u256_to_be(out_norm.x, shared_x_out.data());
    return Error::ok();
}

Error p256_ecdsa_sign(const StaticArray<u8, kP256ScalarSize>& secret_key,
                      ByteRef digest,
                      StaticArray<u8, kP256SignatureSize>& signature_out) noexcept {
    const U256 d = u256_from_be(secret_key.data());
    if (!is_valid_scalar(d)) return Error{ErrorCode::InvalidArgument};

    const U256 z = bits2int_reduce_n(digest);
    const U256 k = rfc6979_generate_k(secret_key, z);
    if (!is_valid_scalar(k)) return Error{ErrorCode::IoError};

    const AffPoint g_mont{fp_to_mont(kGx), fp_to_mont(kGy)};
    const JacPoint r_jac = jac_mul_ct(g_mont, k);
    AffPoint r_norm{};
    if (!jac_to_affine(r_jac, r_norm)) return Error{ErrorCode::VerificationFailed};

    U256 r = r_norm.x;
    u256_cond_sub(r, kN, 0u);
    if (!is_valid_scalar(r)) return Error{ErrorCode::IoError};

    const U256 k_m = fn_to_mont(k);
    const U256 kinv_m = fn_inv(k_m);
    const U256 z_m = fn_to_mont(z);
    const U256 r_m = fn_to_mont(r);
    const U256 d_m = fn_to_mont(d);
    const U256 s_m = fn_mul(kinv_m, fn_add(z_m, fn_mul(r_m, d_m)));
    U256 s = fn_from_mont(s_m);
    if (!is_valid_scalar(s)) return Error{ErrorCode::IoError};

    // Low-S canonical normalization (S <= n / 2).
    if (u256_lt(kNHalf, s)) {
        U256 zero{};
        s = mod_sub(zero, s, kN);
    }

    u256_to_be(r, signature_out.data());
    u256_to_be(s, signature_out.data() + 32u);
    return Error::ok();
}

Error p256_ecdsa_verify(ByteRef public_key,
                        ByteRef digest,
                        const StaticArray<u8, kP256SignatureSize>& signature) noexcept {
    AffPoint q_mont{};
    if (!decode_and_validate_pub(public_key, q_mont)) {
        return Error{ErrorCode::VerificationFailed};
    }

    const U256 r = u256_from_be(signature.data());
    const U256 s = u256_from_be(signature.data() + 32u);
    if (!is_valid_scalar(r) || !is_valid_scalar(s)) {
        return Error{ErrorCode::VerificationFailed};
    }

    const U256 z = bits2int_reduce_n(digest);
    const U256 w_m = fn_inv(fn_to_mont(s));
    const U256 u1 = fn_from_mont(fn_mul(fn_to_mont(z), w_m));
    const U256 u2 = fn_from_mont(fn_mul(fn_to_mont(r), w_m));

    const AffPoint g_mont{fp_to_mont(kGx), fp_to_mont(kGy)};
    // Shamir's trick: compute u1*G + u2*Q in one double loop.
    JacPoint acc{};
    for (usize i = 256u; i-- > 0u;) {
        acc = jac_double(acc);
        if (u256_test_bit(u1, i) != 0ULL) {
            acc = jac_add_affine(acc, g_mont);
        }
        if (u256_test_bit(u2, i) != 0ULL) {
            acc = jac_add_affine(acc, q_mont);
        }
    }

    AffPoint res_norm{};
    if (!jac_to_affine(acc, res_norm)) {
        return Error{ErrorCode::VerificationFailed};
    }
    U256 v = res_norm.x;
    u256_cond_sub(v, kN, 0u);
    return u256_eq(v, r) ? Error::ok() : Error{ErrorCode::VerificationFailed};
}

} // namespace keel::crypto
