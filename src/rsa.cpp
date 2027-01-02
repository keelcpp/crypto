#include "keel/crypto/rsa.h"

#include "keel/crypto/ct.h"
#include "keel/crypto/random.h"
#include "keel/memory.h"

namespace keel::crypto {

namespace {

// ---------------------------------------------------------------------------
// Portable 64-bit full-width limb primitives (zero raw ints / __int128)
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

// Exact 128-bit multiply-accumulate: x * y + acc + carry_in <= (2^64-1)^2 + 2*(2^64-1) = 2^128 - 1.
inline void mul_add_carry(u64 x, u64 y, u64 acc, u64 carry_in, u64& out_lo, u64& carry_out) noexcept {
    u64 lo = 0ULL;
    u64 hi = 0ULL;
    mulu64(x, y, lo, hi);
    const u64 s1 = acc + lo;
    const u64 c1 = (s1 < acc) ? 1ULL : 0ULL;
    const u64 s2 = s1 + carry_in;
    const u64 c2 = (s2 < s1) ? 1ULL : 0ULL;
    out_lo = s2;
    carry_out = hi + c1 + c2;
}

[[nodiscard]] constexpr u64 ct_select_u64(u64 mask, u64 a, u64 b) noexcept {
    return (a & mask) | (b & ~mask);
}

[[nodiscard]] constexpr u64 ct_eq_u64_mask(u64 a, u64 b) noexcept {
    const u64 diff = a ^ b;
    const u64 nz = (diff | (0ULL - diff)) >> 63u;
    return 0ULL - (nz ^ 1ULL);
}

[[nodiscard]] constexpr u64 ct_nonzero_u64(u64 v) noexcept {
    return (v | (0ULL - v)) >> 63u;
}

[[nodiscard]] constexpr usize bit_length_u64(u64 v) noexcept {
    usize bits = 0u;
    while (v != 0ULL) {
        ++bits;
        v >>= 1u;
    }
    return bits;
}

// Computes -m0^{-1} mod 2^64 for odd m0 via 6 Newton-Raphson iterations.
[[nodiscard]] constexpr u64 compute_neg_inv64(u64 m0) noexcept {
    u64 inv = 1ULL;
    for (u32 i = 0u; i < 6u; ++i) {
        inv *= 2ULL - m0 * inv;
    }
    return 0ULL - inv;
}

[[nodiscard]] ByteRef strip_leading_zeros(ByteRef b) noexcept {
    usize off = 0u;
    while (off < b.size() && b[off] == 0u) {
        ++off;
    }
    return b.slice(off);
}

// Deserializes unsigned big-endian bytes into little-endian 64-bit limbs.
[[nodiscard]] bool limbs_from_be(ByteRef be,
                                 u64* out,
                                 usize max_limbs,
                                 usize& active_limbs,
                                 usize& bit_len) noexcept {
    for (usize i = 0u; i < max_limbs; ++i) {
        out[i] = 0ULL;
    }
    const ByteRef clean = strip_leading_zeros(be);
    if (clean.empty()) {
        active_limbs = 0u;
        bit_len = 0u;
        return true;
    }
    if (clean.size() > max_limbs * 8u) {
        active_limbs = 0u;
        bit_len = 0u;
        return false;
    }
    const usize n = clean.size();
    active_limbs = (n + 7u) / 8u;
    for (usize i = 0u; i < n; ++i) {
        const usize rev = n - 1u - i;
        const usize limb_idx = rev / 8u;
        const usize shift = (rev % 8u) * 8u;
        out[limb_idx] |= as<u64>(clean[i]) << shift;
    }
    while (active_limbs > 0u && out[active_limbs - 1u] == 0ULL) {
        --active_limbs;
    }
    if (active_limbs == 0u) {
        bit_len = 0u;
        return true;
    }
    bit_len = (active_limbs - 1u) * 64u + bit_length_u64(out[active_limbs - 1u]);
    return true;
}

// Serializes `n_limbs` little-endian limbs into fixed-size big-endian buffer `out`.
[[nodiscard]] bool limbs_to_be_fixed(const u64* limbs, usize n_limbs, MutByteRef out) noexcept {
    for (usize i = 0u; i < out.size(); ++i) {
        out[i] = 0u;
    }
    const usize total_bytes = n_limbs * 8u;
    for (usize b = 0u; b < total_bytes; ++b) {
        const u8 byte_val = as<u8>((limbs[b / 8u] >> ((b % 8u) * 8u)) & 0xFFULL);
        if (b >= out.size()) {
            if (byte_val != 0u) {
                return false;
            }
        } else {
            out[out.size() - 1u - b] = byte_val;
        }
    }
    return true;
}

[[nodiscard]] Array<u8> limbs_to_be_minimal(const u64* limbs, usize n_limbs, Allocator* alloc) {
    usize active = n_limbs;
    while (active > 0u && limbs[active - 1u] == 0ULL) {
        --active;
    }
    if (active == 0u) {
        Array<u8> z(alloc);
        z.push_back(0u);
        return z;
    }
    const usize bits = (active - 1u) * 64u + bit_length_u64(limbs[active - 1u]);
    const usize bytes = (bits + 7u) / 8u;
    Array<u8> out(alloc);
    out.resize(bytes);
    keel::discard(limbs_to_be_fixed(limbs, active, out.as_mut_ref()));
    return out;
}

[[nodiscard]] u64 limbs_add_ct(const u64* a, const u64* b, u64* out, usize L) noexcept {
    u64 carry = 0ULL;
    for (usize i = 0u; i < L; ++i) {
        addc64(a[i], b[i], carry, out[i], carry);
    }
    return carry;
}

[[nodiscard]] u64 limbs_sub_ct(const u64* a, const u64* b, u64* out, usize L) noexcept {
    u64 borrow = 0ULL;
    for (usize i = 0u; i < L; ++i) {
        subb64(a[i], b[i], borrow, out[i], borrow);
    }
    return borrow;
}

inline void limbs_select_ct(u64 mask, const u64* a, const u64* b, u64* out, usize L) noexcept {
    for (usize i = 0u; i < L; ++i) {
        out[i] = ct_select_u64(mask, a[i], b[i]);
    }
}

[[nodiscard]] bool limbs_is_zero_ct(const u64* a, usize L) noexcept {
    u64 acc = 0ULL;
    for (usize i = 0u; i < L; ++i) {
        acc |= a[i];
    }
    return acc == 0ULL;
}

// Constant-time comparison: returns 1 if a < b, 0 if a >= b.
[[nodiscard]] u64 limbs_lt_ct(const u64* a, const u64* b, usize L) noexcept {
    u64 borrow = 0ULL;
    u64 dummy = 0ULL;
    for (usize i = 0u; i < L; ++i) {
        subb64(a[i], b[i], borrow, dummy, borrow);
    }
    return borrow;
}

[[nodiscard]] bool limbs_eq_ct(const u64* a, const u64* b, usize L) noexcept {
    u64 diff = 0ULL;
    for (usize i = 0u; i < L; ++i) {
        diff |= (a[i] ^ b[i]);
    }
    return diff == 0ULL;
}

// Constant-time modular addition: out = (a + b) mod m, given a, b < m.
inline void mod_add_ct(const u64* a, const u64* b, const u64* m, usize L, u64* out) noexcept {
    u64 sum[kRsaMaxLimbs] = {};
    u64 diff[kRsaMaxLimbs] = {};
    const u64 c = limbs_add_ct(a, b, sum, L);
    const u64 borrow = limbs_sub_ct(sum, m, diff, L);
    const u64 ge = c | (borrow ^ 1ULL);
    const u64 mask = 0ULL - ge;
    limbs_select_ct(mask, diff, sum, out, L);
    detail::secure_zero_raw(sum, L * sizeof(u64));
    detail::secure_zero_raw(diff, L * sizeof(u64));
}

// Constant-time modular subtraction: out = (a - b) mod m, given a, b < m.
inline void mod_sub_ct(const u64* a, const u64* b, const u64* m, usize L, u64* out) noexcept {
    u64 diff[kRsaMaxLimbs] = {};
    u64 fixed[kRsaMaxLimbs] = {};
    const u64 borrow = limbs_sub_ct(a, b, diff, L);
    keel::discard(limbs_add_ct(diff, m, fixed, L));
    const u64 mask = 0ULL - borrow;
    limbs_select_ct(mask, fixed, diff, out, L);
    detail::secure_zero_raw(diff, L * sizeof(u64));
    detail::secure_zero_raw(fixed, L * sizeof(u64));
}

// Computes R^2 mod m where R = 2^(64 * L) via 128 * L constant-time modular doublings.
inline void compute_mont_r2(const u64* m, usize L, u64* r2_out) noexcept {
    for (usize i = 0u; i < L; ++i) {
        r2_out[i] = 0ULL;
    }
    r2_out[0] = 1ULL;
    // Note: m is odd and >= 3 (in practice >= 2^256), so 1 < m.
    const usize total_doublings = 2u * 64u * L;
    for (usize step = 0u; step < total_doublings; ++step) {
        mod_add_ct(r2_out, r2_out, m, L, r2_out);
    }
}

// Constant-time CIOS Montgomery multiplication: out = (a * b * R^{-1}) mod m, R = 2^(64 * L).
inline void mont_mul(const u64* a,
                     const u64* b,
                     const u64* m,
                     u64 m_ninv,
                     usize L,
                     u64* out) noexcept {
    u64 t[kRsaMaxLimbs + 2u] = {};
    for (usize i = 0u; i < L; ++i) {
        u64 carry = 0ULL;
        const u64 ai = a[i];
        for (usize j = 0u; j < L; ++j) {
            mul_add_carry(ai, b[j], t[j], carry, t[j], carry);
        }
        u64 s_l = 0ULL;
        u64 c_l = 0ULL;
        addc64(t[L], carry, 0ULL, s_l, c_l);
        t[L] = s_l;
        t[L + 1u] += c_l;

        const u64 u = t[0] * m_ninv;
        u64 low_zero = 0ULL;
        mul_add_carry(u, m[0], t[0], 0ULL, low_zero, carry);
        for (usize j = 1u; j < L; ++j) {
            mul_add_carry(u, m[j], t[j], carry, t[j - 1u], carry);
        }
        u64 hi0 = 0ULL;
        u64 c_hi = 0ULL;
        addc64(t[L], carry, 0ULL, hi0, c_hi);
        t[L - 1u] = hi0;
        t[L] = t[L + 1u] + c_hi;
        t[L + 1u] = 0ULL;
    }

    u64 diff[kRsaMaxLimbs] = {};
    const u64 borrow = limbs_sub_ct(t, m, diff, L);
    const u64 ge = ct_nonzero_u64(t[L]) | (borrow ^ 1ULL);
    const u64 mask = 0ULL - ge;
    limbs_select_ct(mask, diff, t, out, L);

    detail::secure_zero_raw(t, (L + 2u) * sizeof(u64));
    detail::secure_zero_raw(diff, L * sizeof(u64));
}

inline void mont_from(const u64* a_mont, const u64* m, u64 m_ninv, usize L, u64* out) noexcept {
    u64 one[kRsaMaxLimbs] = {};
    one[0] = 1ULL;
    mont_mul(a_mont, one, m, m_ninv, L, out);
}

// Constant-time wide modular reduction: out = x mod p, where x has x_limbs and p has L >= 2 limbs (p > 2^64).
inline void mont_reduce_wide_ct(const u64* x,
                                usize x_limbs,
                                const u64* p,
                                const u64* r2_p,
                                u64 p_ninv,
                                usize L,
                                u64* out) noexcept {
    u64 two64[kRsaMaxLimbs] = {};
    two64[1] = 1ULL; // 2^64 < p because L >= 4 for all RSA primes
    u64 two64_mont[kRsaMaxLimbs] = {};
    mont_mul(two64, r2_p, p, p_ninv, L, two64_mont);

    u64 acc_mont[kRsaMaxLimbs] = {};
    u64 limb_buf[kRsaMaxLimbs] = {};
    u64 limb_mont[kRsaMaxLimbs] = {};
    for (usize idx = x_limbs; idx > 0u; --idx) {
        mont_mul(acc_mont, two64_mont, p, p_ninv, L, acc_mont);
        limb_buf[0] = x[idx - 1u];
        mont_mul(limb_buf, r2_p, p, p_ninv, L, limb_mont);
        mod_add_ct(acc_mont, limb_mont, p, L, acc_mont);
    }
    mont_from(acc_mont, p, p_ninv, L, out);

    detail::secure_zero_raw(acc_mont, L * sizeof(u64));
    detail::secure_zero_raw(limb_buf, L * sizeof(u64));
    detail::secure_zero_raw(limb_mont, L * sizeof(u64));
}

// Variable-time Montgomery exponentiation for PUBLIC exponents `e` (e.g. 65537).
inline void mont_exp_public(const u64* base,
                            const u64* exp,
                            usize exp_bits,
                            const u64* m,
                            const u64* r2,
                            u64 m_ninv,
                            usize L,
                            u64* out) noexcept {
    u64 one[kRsaMaxLimbs] = {};
    one[0] = 1ULL;
    u64 acc[kRsaMaxLimbs] = {};
    u64 base_m[kRsaMaxLimbs] = {};
    mont_mul(one, r2, m, m_ninv, L, acc);
    mont_mul(base, r2, m, m_ninv, L, base_m);

    for (usize bit = exp_bits; bit > 0u; --bit) {
        mont_mul(acc, acc, m, m_ninv, L, acc);
        const usize b = bit - 1u;
        if (((exp[b / 64u] >> (b % 64u)) & 1ULL) != 0ULL) {
            mont_mul(acc, base_m, m, m_ninv, L, acc);
        }
    }
    mont_from(acc, m, m_ninv, L, out);
}

// Constant-time fixed 4-bit window Montgomery exponentiation for PRIVATE exponents (d, dp, dq).
// Scans all 16 precomputed table entries on every 4-bit window via bitwise masks.
inline void mont_exp_secret_ct(const u64* base,
                               const u64* exp,
                               usize exp_limbs,
                               const u64* m,
                               const u64* r2,
                               u64 m_ninv,
                               usize L,
                               u64* out) noexcept {
    u64 table[16][kRsaMaxLimbs] = {};
    u64 one[kRsaMaxLimbs] = {};
    one[0] = 1ULL;
    mont_mul(one, r2, m, m_ninv, L, table[0]);
    mont_mul(base, r2, m, m_ninv, L, table[1]);
    for (usize k = 2u; k < 16u; ++k) {
        mont_mul(table[k - 1u], table[1], m, m_ninv, L, table[k]);
    }

    u64 acc[kRsaMaxLimbs] = {};
    for (usize i = 0u; i < L; ++i) {
        acc[i] = table[0][i];
    }

    u64 chosen[kRsaMaxLimbs] = {};
    const usize total_windows = exp_limbs * 16u; // 64 bits / 4 = 16 windows per limb
    for (usize w = total_windows; w > 0u; --w) {
        const usize win_idx = w - 1u;
        if (win_idx + 1u < total_windows) {
            mont_mul(acc, acc, m, m_ninv, L, acc);
            mont_mul(acc, acc, m, m_ninv, L, acc);
            mont_mul(acc, acc, m, m_ninv, L, acc);
            mont_mul(acc, acc, m, m_ninv, L, acc);
        }
        const usize limb_i = win_idx / 16u;
        const usize shift = (win_idx % 16u) * 4u;
        const u64 nib = (exp[limb_i] >> shift) & 0xFULL;

        for (usize j = 0u; j < L; ++j) {
            chosen[j] = 0ULL;
        }
        for (u64 k = 0ULL; k < 16ULL; ++k) {
            const u64 mask = ct_eq_u64_mask(nib, k);
            for (usize j = 0u; j < L; ++j) {
                chosen[j] |= (table[k][j] & mask);
            }
        }
        mont_mul(acc, chosen, m, m_ninv, L, acc);
    }

    mont_from(acc, m, m_ninv, L, out);
    detail::secure_zero_raw(table, sizeof(table));
    detail::secure_zero_raw(acc, sizeof(acc));
    detail::secure_zero_raw(chosen, sizeof(chosen));
}

// Schoolbook full multiplication: out (a_limbs + b_limbs limbs) = a * b.
inline void limbs_mul(const u64* a, usize a_limbs, const u64* b, usize b_limbs, u64* out) noexcept {
    for (usize i = 0u; i < a_limbs + b_limbs; ++i) {
        out[i] = 0ULL;
    }
    for (usize i = 0u; i < a_limbs; ++i) {
        u64 carry = 0ULL;
        for (usize j = 0u; j < b_limbs; ++j) {
            mul_add_carry(a[i], b[j], out[i + j], carry, out[i + j], carry);
        }
        out[i + b_limbs] = carry;
    }
}

inline void limbs_shr1(u64* a, usize L, u64 top_carry = 0ULL) noexcept {
    for (usize i = 0u; i < L; ++i) {
        const u64 next_bit = (i + 1u < L) ? (a[i + 1u] << 63u) : (top_carry << 63u);
        a[i] = (a[i] >> 1u) | next_bit;
    }
}

// Binary Extended GCD modular inverse for odd modulus `m`: out = a^{-1} mod m (0 < a < m).
// Returns false if gcd(a, m) != 1.
[[nodiscard]] bool inv_mod_odd(const u64* a, const u64* m, usize L, u64* out) noexcept {
    if (limbs_is_zero_ct(a, L) || (m[0] & 1ULL) == 0ULL) {
        return false;
    }
    u64 u[kRsaMaxLimbs] = {};
    u64 v[kRsaMaxLimbs] = {};
    u64 x1[kRsaMaxLimbs] = {};
    u64 x2[kRsaMaxLimbs] = {};
    for (usize i = 0u; i < L; ++i) {
        u[i] = a[i];
        v[i] = m[i];
    }
    x1[0] = 1ULL;

    auto is_one = [&](const u64* arr) noexcept -> bool {
        if (arr[0] != 1ULL) {
            return false;
        }
        for (usize i = 1u; i < L; ++i) {
            if (arr[i] != 0ULL) {
                return false;
            }
        }
        return true;
    };

    const usize max_iters = 4u * 64u * L + 16u;
    for (usize iter = 0u; iter < max_iters; ++iter) {
        while ((u[0] & 1ULL) == 0ULL) {
            limbs_shr1(u, L);
            if ((x1[0] & 1ULL) == 0ULL) {
                limbs_shr1(x1, L);
            } else {
                const u64 c = limbs_add_ct(x1, m, x1, L);
                limbs_shr1(x1, L, c);
            }
        }
        while ((v[0] & 1ULL) == 0ULL) {
            limbs_shr1(v, L);
            if ((x2[0] & 1ULL) == 0ULL) {
                limbs_shr1(x2, L);
            } else {
                const u64 c = limbs_add_ct(x2, m, x2, L);
                limbs_shr1(x2, L, c);
            }
        }

        if (limbs_lt_ct(u, v, L) == 0ULL) {
            keel::discard(limbs_sub_ct(u, v, u, L));
            mod_sub_ct(x1, x2, m, L, x1);
        } else {
            keel::discard(limbs_sub_ct(v, u, v, L));
            mod_sub_ct(x2, x1, m, L, x2);
        }

        if (limbs_is_zero_ct(u, L)) {
            const bool ok = is_one(v);
            if (ok) {
                for (usize i = 0u; i < L; ++i) {
                    out[i] = x2[i];
                }
            }
            detail::secure_zero_raw(u, sizeof(u));
            detail::secure_zero_raw(v, sizeof(v));
            detail::secure_zero_raw(x1, sizeof(x1));
            detail::secure_zero_raw(x2, sizeof(x2));
            return ok;
        }
        if (limbs_is_zero_ct(v, L)) {
            const bool ok = is_one(u);
            if (ok) {
                for (usize i = 0u; i < L; ++i) {
                    out[i] = x1[i];
                }
            }
            detail::secure_zero_raw(u, sizeof(u));
            detail::secure_zero_raw(v, sizeof(v));
            detail::secure_zero_raw(x1, sizeof(x1));
            detail::secure_zero_raw(x2, sizeof(x2));
            return ok;
        }
    }

    detail::secure_zero_raw(u, sizeof(u));
    detail::secure_zero_raw(v, sizeof(v));
    detail::secure_zero_raw(x1, sizeof(x1));
    detail::secure_zero_raw(x2, sizeof(x2));
    return false;
}

// Divides multi-limb `a` by 32-bit `divisor` > 0, writing quotient into `q_out` and returning remainder.
[[nodiscard]] u64 limbs_div_u32(const u64* a, usize L, u32 divisor, u64* q_out) noexcept {
    u64 rem = 0ULL;
    const u64 d = as<u64>(divisor);
    for (usize idx = L; idx > 0u; --idx) {
        const u64 limb = a[idx - 1u];
        const u64 hi_part = (rem << 32u) | (limb >> 32u);
        const u64 q_hi = hi_part / d;
        const u64 r_hi = hi_part % d;
        const u64 lo_part = (r_hi << 32u) | (limb & 0xFFFFFFFFULL);
        const u64 q_lo = lo_part / d;
        rem = lo_part % d;
        if (q_out != nullptr) {
            q_out[idx - 1u] = (q_hi << 32u) | q_lo;
        }
    }
    return rem;
}

[[nodiscard]] u64 gcd_u64(u64 a, u64 b) noexcept {
    while (b != 0ULL) {
        const u64 r = a % b;
        a = b;
        b = r;
    }
    return a;
}

// Modular inverse of `a` modulo small odd `m` (1 < m <= 0xFFFFFFFF).
[[nodiscard]] bool inv_mod_u64(u64 a, u64 m, u64& inv_out) noexcept {
    i64 t = 0;
    i64 new_t = 1;
    i64 r = as<i64>(m);
    i64 new_r = as<i64>(a % m);
    while (new_r != 0) {
        const i64 q = r / new_r;
        const i64 tmp_t = t - q * new_t;
        t = new_t;
        new_t = tmp_t;
        const i64 tmp_r = r - q * new_r;
        r = new_r;
        new_r = tmp_r;
    }
    if (r != 1) {
        return false;
    }
    if (t < 0) {
        t += as<i64>(m);
    }
    inv_out = as<u64>(t);
    return true;
}

// Bit-by-bit division remainder `a mod m` (used only during `init` if dp/dq are omitted, never on hot path).
inline void limbs_mod_init(const u64* a, usize a_limbs, const u64* m, usize m_limbs, u64* rem_out) noexcept {
    for (usize i = 0u; i < m_limbs; ++i) {
        rem_out[i] = 0ULL;
    }
    const usize total_bits = a_limbs * 64u;
    u64 diff[kRsaMaxLimbs] = {};
    for (usize b = total_bits; b > 0u; --b) {
        const usize bit_idx = b - 1u;
        const u64 in_bit = (a[bit_idx / 64u] >> (bit_idx % 64u)) & 1ULL;
        u64 carry = in_bit;
        for (usize i = 0u; i < m_limbs; ++i) {
            const u64 next_c = rem_out[i] >> 63u;
            rem_out[i] = (rem_out[i] << 1u) | carry;
            carry = next_c;
        }
        const u64 borrow = limbs_sub_ct(rem_out, m, diff, m_limbs);
        const u64 ge = carry | (borrow ^ 1ULL);
        const u64 mask = 0ULL - ge;
        limbs_select_ct(mask, diff, rem_out, rem_out, m_limbs);
    }
    detail::secure_zero_raw(diff, sizeof(diff));
}

// ---------------------------------------------------------------------------
// MGF1 (RFC 8017 Appendix B.2.1) & DigestInfo tables (RFC 8017 §9.2)
// ---------------------------------------------------------------------------
[[nodiscard]] bool is_supported_rsa_hash(DigestAlgorithm alg) noexcept {
    return alg == DigestAlgorithm::Sha1 || alg == DigestAlgorithm::Sha224 ||
           alg == DigestAlgorithm::Sha256 || alg == DigestAlgorithm::Sha384 ||
           alg == DigestAlgorithm::Sha512;
}

void mgf1_xor(DigestAlgorithm alg, ByteRef seed, MutByteRef buf) noexcept {
    const usize hlen = digest_output_size(alg);
    u8 counter_be[4] = {};
    u8 digest[kMaxDigestSize] = {};
    u32 ctr = 0u;
    usize off = 0u;
    while (off < buf.size()) {
        counter_be[0] = as<u8>((ctr >> 24u) & 0xFFu);
        counter_be[1] = as<u8>((ctr >> 16u) & 0xFFu);
        counter_be[2] = as<u8>((ctr >> 8u) & 0xFFu);
        counter_be[3] = as<u8>(ctr & 0xFFu);
        Digest d(alg);
        d.update(seed);
        d.update(ByteRef(counter_be, 4u));
        keel::discard(d.finalize_into(MutByteRef(digest, hlen)));
        const usize take = (buf.size() - off < hlen) ? (buf.size() - off) : hlen;
        for (usize i = 0u; i < take; ++i) {
            buf[off + i] = as<u8>(buf[off + i] ^ digest[i]);
        }
        off += take;
        ++ctr;
    }
    detail::secure_zero_raw(digest, sizeof(digest));
}

[[nodiscard]] ByteRef pkcs1_digest_info_prefix(DigestAlgorithm alg) noexcept {
    static constexpr u8 kDiSha1[] = {
        0x30u, 0x21u, 0x30u, 0x09u, 0x06u, 0x05u, 0x2Bu, 0x0Eu,
        0x03u, 0x02u, 0x1Au, 0x05u, 0x00u, 0x04u, 0x14u
    };
    static constexpr u8 kDiSha224[] = {
        0x30u, 0x2Du, 0x30u, 0x0Du, 0x06u, 0x09u, 0x60u, 0x86u, 0x48u, 0x01u,
        0x65u, 0x03u, 0x04u, 0x02u, 0x04u, 0x05u, 0x00u, 0x04u, 0x1Cu
    };
    static constexpr u8 kDiSha256[] = {
        0x30u, 0x31u, 0x30u, 0x0Du, 0x06u, 0x09u, 0x60u, 0x86u, 0x48u, 0x01u,
        0x65u, 0x03u, 0x04u, 0x02u, 0x01u, 0x05u, 0x00u, 0x04u, 0x20u
    };
    static constexpr u8 kDiSha384[] = {
        0x30u, 0x41u, 0x30u, 0x0Du, 0x06u, 0x09u, 0x60u, 0x86u, 0x48u, 0x01u,
        0x65u, 0x03u, 0x04u, 0x02u, 0x02u, 0x05u, 0x00u, 0x04u, 0x30u
    };
    static constexpr u8 kDiSha512[] = {
        0x30u, 0x51u, 0x30u, 0x0Du, 0x06u, 0x09u, 0x60u, 0x86u, 0x48u, 0x01u,
        0x65u, 0x03u, 0x04u, 0x02u, 0x03u, 0x05u, 0x00u, 0x04u, 0x40u
    };

    switch (alg) {
    case DigestAlgorithm::Sha1:   return ByteRef(kDiSha1, sizeof(kDiSha1));
    case DigestAlgorithm::Sha224: return ByteRef(kDiSha224, sizeof(kDiSha224));
    case DigestAlgorithm::Sha256: return ByteRef(kDiSha256, sizeof(kDiSha256));
    case DigestAlgorithm::Sha384: return ByteRef(kDiSha384, sizeof(kDiSha384));
    case DigestAlgorithm::Sha512: return ByteRef(kDiSha512, sizeof(kDiSha512));
    default:                      return ByteRef{};
    }
}

// ---------------------------------------------------------------------------
// Small-prime table & Montgomery Miller-Rabin for FIPS 186-5 RSA keygen
// ---------------------------------------------------------------------------
constexpr u16 kSmallPrimes[] = {
    3u, 5u, 7u, 11u, 13u, 17u, 19u, 23u, 29u, 31u, 37u, 41u, 43u, 47u, 53u, 59u,
    61u, 67u, 71u, 73u, 79u, 83u, 89u, 97u, 101u, 103u, 107u, 109u, 113u, 127u, 131u, 137u,
    139u, 149u, 151u, 157u, 163u, 167u, 173u, 179u, 181u, 191u, 193u, 197u, 199u, 211u, 223u, 227u,
    229u, 233u, 239u, 241u, 251u, 257u, 263u, 269u, 271u, 277u, 281u, 283u, 293u, 307u, 311u, 313u,
    317u, 331u, 337u, 347u, 349u, 353u, 359u, 367u, 373u, 379u, 383u, 389u, 397u, 401u, 409u, 419u,
    421u, 431u, 433u, 439u, 443u, 449u, 457u, 461u, 463u, 467u, 479u, 487u, 491u, 499u, 503u, 509u,
    521u, 523u, 541u, 547u, 557u, 563u, 569u, 571u, 577u, 587u, 593u, 599u, 601u, 607u, 613u, 617u,
    619u, 631u, 641u, 643u, 647u, 653u, 659u, 661u, 673u, 677u, 683u, 691u, 701u, 709u, 719u, 727u
};
constexpr usize kNumSmallPrimes = sizeof(kSmallPrimes) / sizeof(kSmallPrimes[0]);

[[nodiscard]] bool miller_rabin_mont(const u64* n, usize L, usize n_bits) noexcept {
    // Write n - 1 = d * 2^s with d odd.
    u64 nm1[kRsaMaxPrimeLimbs] = {};
    for (usize i = 0u; i < L; ++i) {
        nm1[i] = n[i];
    }
    nm1[0] -= 1ULL;

    u64 d[kRsaMaxPrimeLimbs] = {};
    for (usize i = 0u; i < L; ++i) {
        d[i] = nm1[i];
    }
    usize s = 0u;
    while ((d[0] & 1ULL) == 0ULL) {
        limbs_shr1(d, L);
        ++s;
    }
    usize d_active = L;
    while (d_active > 0u && d[d_active - 1u] == 0ULL) {
        --d_active;
    }
    const usize d_bits = (d_active == 0u) ? 0u : ((d_active - 1u) * 64u + bit_length_u64(d[d_active - 1u]));

    const u64 n_ninv = compute_neg_inv64(n[0]);
    u64 r2[kRsaMaxPrimeLimbs] = {};
    compute_mont_r2(n, L, r2);

    u64 one_mont[kRsaMaxPrimeLimbs] = {};
    u64 nm1_mont[kRsaMaxPrimeLimbs] = {};
    {
        u64 one[kRsaMaxPrimeLimbs] = {};
        one[0] = 1ULL;
        mont_mul(one, r2, n, n_ninv, L, one_mont);
        mont_mul(nm1, r2, n, n_ninv, L, nm1_mont);
    }

    const usize byte_len = (n_bits + 7u) / 8u;
    const usize top_unused = byte_len * 8u - n_bits;
    const u8 top_mask = as<u8>(0xFFu >> top_unused);

    u8 rnd_buf[kRsaMaxBytes] = {};
    u64 a[kRsaMaxPrimeLimbs] = {};
    u64 x[kRsaMaxPrimeLimbs] = {};
    u64 x_mont[kRsaMaxPrimeLimbs] = {};

    // 16 random-base Miller-Rabin rounds (< 4^-16 = 2^-32 false positive per candidate).
    for (u32 round = 0u; round < 16u; ++round) {
        if (random_bytes(MutByteRef(rnd_buf, byte_len)).is_err()) {
            return false;
        }
        rnd_buf[0] = as<u8>(rnd_buf[0] & top_mask);
        usize a_limbs = 0u;
        usize a_bits = 0u;
        keel::discard(limbs_from_be(ByteRef(rnd_buf, byte_len), a, L, a_limbs, a_bits));
        // Clamp witness into [2, n - 2].
        if (limbs_lt_ct(a, nm1, L) == 0ULL) {
            keel::discard(limbs_sub_ct(a, nm1, a, L));
        }
        if (a_limbs == 0u || (a_limbs == 1u && a[0] < 2ULL)) {
            a[0] = 2ULL + as<u64>(round);
        }

        mont_exp_public(a, d, d_bits, n, r2, n_ninv, L, x);
        mont_mul(x, r2, n, n_ninv, L, x_mont);
        if (limbs_eq_ct(x_mont, one_mont, L) || limbs_eq_ct(x_mont, nm1_mont, L)) {
            continue;
        }
        bool passed = false;
        for (usize r = 1u; r < s; ++r) {
            mont_mul(x_mont, x_mont, n, n_ninv, L, x_mont);
            if (limbs_eq_ct(x_mont, nm1_mont, L)) {
                passed = true;
                break;
            }
            if (limbs_eq_ct(x_mont, one_mont, L)) {
                break;
            }
        }
        if (!passed) {
            detail::secure_zero_raw(rnd_buf, sizeof(rnd_buf));
            detail::secure_zero_raw(a, sizeof(a));
            detail::secure_zero_raw(x, sizeof(x));
            detail::secure_zero_raw(x_mont, sizeof(x_mont));
            detail::secure_zero_raw(nm1, sizeof(nm1));
            detail::secure_zero_raw(d, sizeof(d));
            return false;
        }
    }

    detail::secure_zero_raw(rnd_buf, sizeof(rnd_buf));
    detail::secure_zero_raw(a, sizeof(a));
    detail::secure_zero_raw(x, sizeof(x));
    detail::secure_zero_raw(x_mont, sizeof(x_mont));
    detail::secure_zero_raw(nm1, sizeof(nm1));
    detail::secure_zero_raw(d, sizeof(d));
    return true;
}

[[nodiscard]] Error generate_rsa_prime(usize p_bits, u32 pub_e, u64* p_out, usize& p_limbs_out) noexcept {
    const usize byte_len = p_bits / 8u;
    const usize L = (p_bits + 63u) / 64u;
    p_limbs_out = L;

    u8 buf[kRsaMaxBytes / 2u + 8u] = {};
    u32 rems[kNumSmallPrimes] = {};

    for (u32 outer = 0u; outer < 4096u; ++outer) {
        KEEL_TRY(random_bytes(MutByteRef(buf, byte_len)));
        // Force top 2 bits to 11 so p >= 3 * 2^(p_bits - 2) -> p * q >= 9/16 * 2^bits > 2^(bits - 1).
        buf[0] = as<u8>(buf[0] | 0xC0u);
        buf[byte_len - 1u] = as<u8>(buf[byte_len - 1u] | 0x01u);

        usize act = 0u;
        usize bl = 0u;
        if (!limbs_from_be(ByteRef(buf, byte_len), p_out, L, act, bl) || bl != p_bits) {
            continue;
        }

        for (usize i = 0u; i < kNumSmallPrimes; ++i) {
            rems[i] = as<u32>(limbs_div_u32(p_out, L, kSmallPrimes[i], nullptr));
        }

        for (u32 step = 0u; step < 2048u; ++step) {
            bool composite = false;
            for (usize i = 0u; i < kNumSmallPrimes; ++i) {
                if (rems[i] == 0u) {
                    composite = true;
                    break;
                }
            }
            if (!composite) {
                // Ensure gcd(p - 1, e) == 1.
                u64 pm1[kRsaMaxPrimeLimbs] = {};
                for (usize i = 0u; i < L; ++i) {
                    pm1[i] = p_out[i];
                }
                pm1[0] -= 1ULL;
                const u64 rem_e = limbs_div_u32(pm1, L, pub_e, nullptr);
                detail::secure_zero_raw(pm1, sizeof(pm1));

                if (gcd_u64(rem_e, as<u64>(pub_e)) == 1ULL && miller_rabin_mont(p_out, L, p_bits)) {
                    detail::secure_zero_raw(buf, sizeof(buf));
                    return Error::ok();
                }
            }

            // Advance candidate by +2 without overflowing p_bits.
            u64 c = 2ULL;
            for (usize i = 0u; i < L && c != 0ULL; ++i) {
                addc64(p_out[i], c, 0ULL, p_out[i], c);
            }
            if (c != 0ULL || bit_length_u64(p_out[L - 1u]) + (L - 1u) * 64u != p_bits) {
                break;
            }
            for (usize i = 0u; i < kNumSmallPrimes; ++i) {
                u32 r = rems[i] + 2u;
                if (r >= kSmallPrimes[i]) {
                    r -= kSmallPrimes[i];
                }
                rems[i] = r;
            }
        }
    }

    detail::secure_zero_raw(buf, sizeof(buf));
    return Error{ErrorCode::NotConverged, 0};
}

} // namespace

// ============================================================================
// RsaPublicKey
// ============================================================================
Result<RsaPublicKey> RsaPublicKey::from_components(ByteRef n_be, ByteRef e_be) noexcept {
    RsaPublicKey key{};
    KEEL_TRY(key.init(n_be, e_be));
    return key;
}

Error RsaPublicKey::init(ByteRef n_be, ByteRef e_be) noexcept {
    m_mod_bits = 0u;
    m_n_limbs = 0u;
    m_e_bits = 0u;
    m_n_ninv = 0ULL;

    usize n_limbs = 0u;
    usize n_bits = 0u;
    if (!limbs_from_be(n_be, m_n.data(), kRsaMaxLimbs, n_limbs, n_bits)) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    if (n_bits < kRsaMinBits || n_bits > kRsaMaxBits || (m_n[0] & 1ULL) == 0ULL) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    usize e_limbs = 0u;
    usize e_bits = 0u;
    if (!limbs_from_be(e_be, m_e.data(), kRsaMaxLimbs, e_limbs, e_bits)) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    // RFC 8017 / FIPS 186-5: public exponent e must be odd, >= 3, and < n.
    if (e_bits < 2u || (m_e[0] & 1ULL) == 0ULL || limbs_lt_ct(m_e.data(), m_n.data(), n_limbs) == 0ULL) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    m_n_limbs = n_limbs;
    m_mod_bits = n_bits;
    m_e_bits = e_bits;
    m_n_ninv = compute_neg_inv64(m_n[0]);
    compute_mont_r2(m_n.data(), m_n_limbs, m_r2_n.data());
    return Error::ok();
}

Error RsaPublicKey::export_modulus_be(MutByteRef out) const noexcept {
    if (!valid() || out.size() != modulus_bytes()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    return limbs_to_be_fixed(m_n.data(), m_n_limbs, out) ? Error::ok()
                                                         : Error{ErrorCode::InvalidArgument, 0};
}

Array<u8> RsaPublicKey::modulus_be(Allocator* alloc) const {
    if (!valid()) {
        return Array<u8>(alloc);
    }
    Array<u8> out(alloc);
    out.resize(modulus_bytes());
    keel::discard(limbs_to_be_fixed(m_n.data(), m_n_limbs, out.as_mut_ref()));
    return out;
}

Array<u8> RsaPublicKey::exponent_be(Allocator* alloc) const {
    if (!valid()) {
        return Array<u8>(alloc);
    }
    return limbs_to_be_minimal(m_e.data(), m_n_limbs, alloc);
}

Error RsaPublicKey::raw_public(ByteRef in_be, MutByteRef out_be) const noexcept {
    const usize k = modulus_bytes();
    if (!valid() || in_be.size() != k || out_be.size() != k) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    u64 m[kRsaMaxLimbs] = {};
    usize m_limbs = 0u;
    usize m_bits = 0u;
    if (!limbs_from_be(in_be, m, m_n_limbs, m_limbs, m_bits)) {
        return Error{ErrorCode::VerificationFailed, 0};
    }
    if (limbs_lt_ct(m, m_n.data(), m_n_limbs) == 0ULL) {
        return Error{ErrorCode::VerificationFailed, 0};
    }
    u64 res[kRsaMaxLimbs] = {};
    mont_exp_public(m, m_e.data(), m_e_bits, m_n.data(), m_r2_n.data(), m_n_ninv, m_n_limbs, res);
    keel::discard(limbs_to_be_fixed(res, m_n_limbs, out_be));
    return Error::ok();
}

// ============================================================================
// RsaPrivateKey
// ============================================================================
RsaPrivateKey::~RsaPrivateKey() noexcept {
    clear();
}

RsaPrivateKey::RsaPrivateKey(RsaPrivateKey&& other) noexcept
    : m_pub(other.m_pub),
      m_d(other.m_d),
      m_d_limbs(other.m_d_limbs),
      m_has_crt(other.m_has_crt),
      m_p_limbs(other.m_p_limbs),
      m_q_limbs(other.m_q_limbs),
      m_p_ninv(other.m_p_ninv),
      m_q_ninv(other.m_q_ninv),
      m_p(other.m_p),
      m_r2_p(other.m_r2_p),
      m_dp(other.m_dp),
      m_q(other.m_q),
      m_r2_q(other.m_r2_q),
      m_dq(other.m_dq),
      m_qinv(other.m_qinv) {
    other.clear();
}

RsaPrivateKey& RsaPrivateKey::operator=(RsaPrivateKey&& other) noexcept {
    if (this != &other) {
        clear();
        m_pub = other.m_pub;
        m_d = other.m_d;
        m_d_limbs = other.m_d_limbs;
        m_has_crt = other.m_has_crt;
        m_p_limbs = other.m_p_limbs;
        m_q_limbs = other.m_q_limbs;
        m_p_ninv = other.m_p_ninv;
        m_q_ninv = other.m_q_ninv;
        m_p = other.m_p;
        m_r2_p = other.m_r2_p;
        m_dp = other.m_dp;
        m_q = other.m_q;
        m_r2_q = other.m_r2_q;
        m_dq = other.m_dq;
        m_qinv = other.m_qinv;
        other.clear();
    }
    return *this;
}

void RsaPrivateKey::clear() noexcept {
    secure_zero_slice(m_d.as_mut_ref());
    secure_zero_slice(m_p.as_mut_ref());
    secure_zero_slice(m_r2_p.as_mut_ref());
    secure_zero_slice(m_dp.as_mut_ref());
    secure_zero_slice(m_q.as_mut_ref());
    secure_zero_slice(m_r2_q.as_mut_ref());
    secure_zero_slice(m_dq.as_mut_ref());
    secure_zero_slice(m_qinv.as_mut_ref());
    m_pub = RsaPublicKey{};
    m_d_limbs = 0u;
    m_has_crt = false;
    m_p_limbs = 0u;
    m_q_limbs = 0u;
    m_p_ninv = 0ULL;
    m_q_ninv = 0ULL;
}

Result<RsaPrivateKey> RsaPrivateKey::from_components(
    ByteRef n_be,
    ByteRef e_be,
    ByteRef d_be,
    ByteRef p_be,
    ByteRef q_be,
    ByteRef dp_be,
    ByteRef dq_be,
    ByteRef qinv_be) noexcept {
    RsaPrivateKey key{};
    KEEL_TRY(key.init(n_be, e_be, d_be, p_be, q_be, dp_be, dq_be, qinv_be));
    return key;
}

Error RsaPrivateKey::init(
    ByteRef n_be,
    ByteRef e_be,
    ByteRef d_be,
    ByteRef p_be,
    ByteRef q_be,
    ByteRef dp_be,
    ByteRef dq_be,
    ByteRef qinv_be) noexcept {
    clear();
    KEEL_TRY(m_pub.init(n_be, e_be));

    usize d_limbs = 0u;
    usize d_bits = 0u;
    if (!limbs_from_be(d_be, m_d.data(), m_pub.m_n_limbs, d_limbs, d_bits) ||
        d_bits < 2u || limbs_lt_ct(m_d.data(), m_pub.m_n.data(), m_pub.m_n_limbs) == 0ULL) {
        clear();
        return Error{ErrorCode::InvalidArgument, 0};
    }
    m_d_limbs = m_pub.m_n_limbs;

    const ByteRef p_clean = strip_leading_zeros(p_be);
    const ByteRef q_clean = strip_leading_zeros(q_be);
    if (!p_clean.empty() && !q_clean.empty()) {
        usize p_limbs = 0u;
        usize p_bits = 0u;
        usize q_limbs = 0u;
        usize q_bits = 0u;
        if (!limbs_from_be(p_clean, m_p.data(), kRsaMaxPrimeLimbs, p_limbs, p_bits) ||
            !limbs_from_be(q_clean, m_q.data(), kRsaMaxPrimeLimbs, q_limbs, q_bits)) {
            clear();
            return Error{ErrorCode::InvalidArgument, 0};
        }
        if (p_limbs < 4u || q_limbs < 4u || (m_p[0] & 1ULL) == 0ULL || (m_q[0] & 1ULL) == 0ULL) {
            clear();
            return Error{ErrorCode::InvalidArgument, 0};
        }
        if (p_limbs + q_limbs > kRsaMaxLimbs + 2u) {
            clear();
            return Error{ErrorCode::InvalidArgument, 0};
        }

        // Verify p * q == n.
        u64 prod[kRsaMaxLimbs + 4u] = {};
        limbs_mul(m_p.data(), p_limbs, m_q.data(), q_limbs, prod);
        bool pq_ok = limbs_eq_ct(prod, m_pub.m_n.data(), m_pub.m_n_limbs);
        for (usize i = m_pub.m_n_limbs; i < p_limbs + q_limbs; ++i) {
            if (prod[i] != 0ULL) {
                pq_ok = false;
            }
        }
        detail::secure_zero_raw(prod, sizeof(prod));
        if (!pq_ok) {
            clear();
            return Error{ErrorCode::InvalidArgument, 0};
        }

        m_p_limbs = p_limbs;
        m_q_limbs = q_limbs;
        m_p_ninv = compute_neg_inv64(m_p[0]);
        m_q_ninv = compute_neg_inv64(m_q[0]);
        compute_mont_r2(m_p.data(), m_p_limbs, m_r2_p.data());
        compute_mont_r2(m_q.data(), m_q_limbs, m_r2_q.data());

        if (!strip_leading_zeros(dp_be).empty() &&
            !strip_leading_zeros(dq_be).empty() &&
            !strip_leading_zeros(qinv_be).empty()) {
            usize dp_l = 0u, dp_b = 0u, dq_l = 0u, dq_b = 0u, qi_l = 0u, qi_b = 0u;
            if (!limbs_from_be(dp_be, m_dp.data(), m_p_limbs, dp_l, dp_b) ||
                !limbs_from_be(dq_be, m_dq.data(), m_q_limbs, dq_l, dq_b) ||
                !limbs_from_be(qinv_be, m_qinv.data(), m_p_limbs, qi_l, qi_b) ||
                dp_b == 0u || dq_b == 0u || qi_b == 0u ||
                limbs_lt_ct(m_dp.data(), m_p.data(), m_p_limbs) == 0ULL ||
                limbs_lt_ct(m_dq.data(), m_q.data(), m_q_limbs) == 0ULL ||
                limbs_lt_ct(m_qinv.data(), m_p.data(), m_p_limbs) == 0ULL) {
                clear();
                return Error{ErrorCode::InvalidArgument, 0};
            }
            // Verify (q * qinv) mod p == 1.
            u64 q_mod_p[kRsaMaxPrimeLimbs] = {};
            mont_reduce_wide_ct(m_q.data(), m_q_limbs, m_p.data(), m_r2_p.data(), m_p_ninv, m_p_limbs, q_mod_p);
            u64 q_m[kRsaMaxPrimeLimbs] = {};
            u64 qi_m[kRsaMaxPrimeLimbs] = {};
            u64 check_one[kRsaMaxPrimeLimbs] = {};
            mont_mul(q_mod_p, m_r2_p.data(), m_p.data(), m_p_ninv, m_p_limbs, q_m);
            mont_mul(m_qinv.data(), m_r2_p.data(), m_p.data(), m_p_ninv, m_p_limbs, qi_m);
            mont_mul(q_m, qi_m, m_p.data(), m_p_ninv, m_p_limbs, check_one);
            mont_from(check_one, m_p.data(), m_p_ninv, m_p_limbs, check_one);
            bool inv_ok = (check_one[0] == 1ULL);
            for (usize i = 1u; i < m_p_limbs; ++i) {
                if (check_one[i] != 0ULL) {
                    inv_ok = false;
                }
            }
            detail::secure_zero_raw(q_mod_p, sizeof(q_mod_p));
            detail::secure_zero_raw(q_m, sizeof(q_m));
            detail::secure_zero_raw(qi_m, sizeof(qi_m));
            detail::secure_zero_raw(check_one, sizeof(check_one));
            if (!inv_ok) {
                clear();
                return Error{ErrorCode::InvalidArgument, 0};
            }
        } else {
            // Auto-derive dp = d mod (p - 1), dq = d mod (q - 1), qinv = (q mod p)^{-1} mod p.
            u64 pm1[kRsaMaxPrimeLimbs] = {};
            u64 qm1[kRsaMaxPrimeLimbs] = {};
            for (usize i = 0u; i < m_p_limbs; ++i) {
                pm1[i] = m_p[i];
            }
            for (usize i = 0u; i < m_q_limbs; ++i) {
                qm1[i] = m_q[i];
            }
            pm1[0] -= 1ULL;
            qm1[0] -= 1ULL;
            limbs_mod_init(m_d.data(), m_d_limbs, pm1, m_p_limbs, m_dp.data());
            limbs_mod_init(m_d.data(), m_d_limbs, qm1, m_q_limbs, m_dq.data());

            u64 q_mod_p[kRsaMaxPrimeLimbs] = {};
            mont_reduce_wide_ct(m_q.data(), m_q_limbs, m_p.data(), m_r2_p.data(), m_p_ninv, m_p_limbs, q_mod_p);
            const bool inv_ok = inv_mod_odd(q_mod_p, m_p.data(), m_p_limbs, m_qinv.data());
            detail::secure_zero_raw(pm1, sizeof(pm1));
            detail::secure_zero_raw(qm1, sizeof(qm1));
            detail::secure_zero_raw(q_mod_p, sizeof(q_mod_p));
            if (!inv_ok) {
                clear();
                return Error{ErrorCode::InvalidArgument, 0};
            }
        }
        m_has_crt = true;
    }

    return Error::ok();
}

Array<u8> RsaPrivateKey::private_exponent_be(Allocator* alloc) const {
    return valid() ? limbs_to_be_minimal(m_d.data(), m_d_limbs, alloc) : Array<u8>(alloc);
}

Array<u8> RsaPrivateKey::prime_p_be(Allocator* alloc) const {
    return (valid() && m_has_crt) ? limbs_to_be_minimal(m_p.data(), m_p_limbs, alloc) : Array<u8>(alloc);
}

Array<u8> RsaPrivateKey::prime_q_be(Allocator* alloc) const {
    return (valid() && m_has_crt) ? limbs_to_be_minimal(m_q.data(), m_q_limbs, alloc) : Array<u8>(alloc);
}

Array<u8> RsaPrivateKey::crt_dp_be(Allocator* alloc) const {
    return (valid() && m_has_crt) ? limbs_to_be_minimal(m_dp.data(), m_p_limbs, alloc) : Array<u8>(alloc);
}

Array<u8> RsaPrivateKey::crt_dq_be(Allocator* alloc) const {
    return (valid() && m_has_crt) ? limbs_to_be_minimal(m_dq.data(), m_q_limbs, alloc) : Array<u8>(alloc);
}

Array<u8> RsaPrivateKey::crt_qinv_be(Allocator* alloc) const {
    return (valid() && m_has_crt) ? limbs_to_be_minimal(m_qinv.data(), m_p_limbs, alloc) : Array<u8>(alloc);
}

Error RsaPrivateKey::raw_private(ByteRef in_be, MutByteRef out_be) const noexcept {
    const usize k = modulus_bytes();
    if (!valid() || in_be.size() != k || out_be.size() != k) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    const usize L = m_pub.m_n_limbs;
    u64 m[kRsaMaxLimbs] = {};
    usize m_limbs = 0u;
    usize m_bits = 0u;
    if (!limbs_from_be(in_be, m, L, m_limbs, m_bits) ||
        limbs_lt_ct(m, m_pub.m_n.data(), L) == 0ULL) {
        detail::secure_zero_raw(m, sizeof(m));
        return Error{ErrorCode::VerificationFailed, 0};
    }

    // 1. Multiplicative CSPRNG blinding: choose random r in [2, n - 1] with gcd(r, n) == 1.
    u8 rnd_bytes[kRsaMaxBytes] = {};
    u64 r[kRsaMaxLimbs] = {};
    u64 r_inv[kRsaMaxLimbs] = {};
    bool blind_ok = false;
    const usize top_unused = k * 8u - m_pub.m_mod_bits;
    const u8 top_mask = as<u8>(0xFFu >> top_unused);

    for (u32 tries = 0u; tries < 16u; ++tries) {
        if (random_bytes(MutByteRef(rnd_bytes, k)).is_err()) {
            detail::secure_zero_raw(m, sizeof(m));
            return Error{ErrorCode::IoError, 0};
        }
        rnd_bytes[0] = as<u8>(rnd_bytes[0] & top_mask);
        usize rl = 0u;
        usize rb = 0u;
        keel::discard(limbs_from_be(ByteRef(rnd_bytes, k), r, L, rl, rb));
        if (limbs_lt_ct(r, m_pub.m_n.data(), L) == 0ULL) {
            keel::discard(limbs_sub_ct(r, m_pub.m_n.data(), r, L));
        }
        if (limbs_is_zero_ct(r, L) || (r[0] <= 1ULL && rl <= 1u)) {
            r[0] = 2ULL;
        }
        if (inv_mod_odd(r, m_pub.m_n.data(), L, r_inv)) {
            blind_ok = true;
            break;
        }
    }
    detail::secure_zero_raw(rnd_bytes, sizeof(rnd_bytes));
    if (!blind_ok) {
        detail::secure_zero_raw(m, sizeof(m));
        detail::secure_zero_raw(r, sizeof(r));
        return Error{ErrorCode::NotConverged, 0};
    }

    // Compute r^e mod n and m_blind = (m * r^e) mod n.
    u64 r_e[kRsaMaxLimbs] = {};
    mont_exp_public(r, m_pub.m_e.data(), m_pub.m_e_bits, m_pub.m_n.data(), m_pub.m_r2_n.data(), m_pub.m_n_ninv, L, r_e);

    u64 m_mont[kRsaMaxLimbs] = {};
    u64 re_mont[kRsaMaxLimbs] = {};
    u64 m_blind[kRsaMaxLimbs] = {};
    mont_mul(m, m_pub.m_r2_n.data(), m_pub.m_n.data(), m_pub.m_n_ninv, L, m_mont);
    mont_mul(r_e, m_pub.m_r2_n.data(), m_pub.m_n.data(), m_pub.m_n_ninv, L, re_mont);
    mont_mul(m_mont, re_mont, m_pub.m_n.data(), m_pub.m_n_ninv, L, m_blind);
    mont_from(m_blind, m_pub.m_n.data(), m_pub.m_n_ninv, L, m_blind);

    // 2. Constant-time private exponentiation (CRT when available, full-width fallback otherwise).
    u64 s_blind[kRsaMaxLimbs] = {};
    if (m_has_crt) {
        const usize Lp = m_p_limbs;
        const usize Lq = m_q_limbs;
        u64 mp[kRsaMaxPrimeLimbs] = {};
        u64 mq[kRsaMaxPrimeLimbs] = {};
        u64 s1[kRsaMaxPrimeLimbs] = {};
        u64 s2[kRsaMaxPrimeLimbs] = {};
        u64 s2_mod_p[kRsaMaxPrimeLimbs] = {};
        u64 diff_p[kRsaMaxPrimeLimbs] = {};
        u64 h[kRsaMaxPrimeLimbs] = {};
        u64 qinv_m[kRsaMaxPrimeLimbs] = {};
        u64 hq[kRsaMaxLimbs + 4u] = {};

        mont_reduce_wide_ct(m_blind, L, m_p.data(), m_r2_p.data(), m_p_ninv, Lp, mp);
        mont_reduce_wide_ct(m_blind, L, m_q.data(), m_r2_q.data(), m_q_ninv, Lq, mq);

        mont_exp_secret_ct(mp, m_dp.data(), Lp, m_p.data(), m_r2_p.data(), m_p_ninv, Lp, s1);
        mont_exp_secret_ct(mq, m_dq.data(), Lq, m_q.data(), m_r2_q.data(), m_q_ninv, Lq, s2);

        // Garner's recombination: h = ((s1 - (s2 mod p)) * qinv) mod p; s_blind = s2 + h * q.
        mont_reduce_wide_ct(s2, Lq, m_p.data(), m_r2_p.data(), m_p_ninv, Lp, s2_mod_p);
        mod_sub_ct(s1, s2_mod_p, m_p.data(), Lp, diff_p);
        mont_mul(diff_p, m_r2_p.data(), m_p.data(), m_p_ninv, Lp, diff_p);
        mont_mul(m_qinv.data(), m_r2_p.data(), m_p.data(), m_p_ninv, Lp, qinv_m);
        mont_mul(diff_p, qinv_m, m_p.data(), m_p_ninv, Lp, h);
        mont_from(h, m_p.data(), m_p_ninv, Lp, h);

        limbs_mul(h, Lp, m_q.data(), Lq, hq);
        u64 carry = 0ULL;
        for (usize i = 0u; i < L; ++i) {
            const u64 s2_i = (i < Lq) ? s2[i] : 0ULL;
            addc64(hq[i], s2_i, carry, s_blind[i], carry);
        }

        detail::secure_zero_raw(mp, sizeof(mp));
        detail::secure_zero_raw(mq, sizeof(mq));
        detail::secure_zero_raw(s1, sizeof(s1));
        detail::secure_zero_raw(s2, sizeof(s2));
        detail::secure_zero_raw(s2_mod_p, sizeof(s2_mod_p));
        detail::secure_zero_raw(diff_p, sizeof(diff_p));
        detail::secure_zero_raw(h, sizeof(h));
        detail::secure_zero_raw(qinv_m, sizeof(qinv_m));
        detail::secure_zero_raw(hq, sizeof(hq));
    } else {
        mont_exp_secret_ct(m_blind, m_d.data(), m_d_limbs, m_pub.m_n.data(), m_pub.m_r2_n.data(), m_pub.m_n_ninv, L, s_blind);
    }

    // 3. Unblind: s = (s_blind * r^{-1}) mod n.
    u64 sb_mont[kRsaMaxLimbs] = {};
    u64 rinv_mont[kRsaMaxLimbs] = {};
    u64 s[kRsaMaxLimbs] = {};
    mont_mul(s_blind, m_pub.m_r2_n.data(), m_pub.m_n.data(), m_pub.m_n_ninv, L, sb_mont);
    mont_mul(r_inv, m_pub.m_r2_n.data(), m_pub.m_n.data(), m_pub.m_n_ninv, L, rinv_mont);
    mont_mul(sb_mont, rinv_mont, m_pub.m_n.data(), m_pub.m_n_ninv, L, s);
    mont_from(s, m_pub.m_n.data(), m_pub.m_n_ninv, L, s);

    // 4. Mandatory Bellcore CRT fault check: verify s^e mod n == m before releasing output.
    u64 verify_m[kRsaMaxLimbs] = {};
    mont_exp_public(s, m_pub.m_e.data(), m_pub.m_e_bits, m_pub.m_n.data(), m_pub.m_r2_n.data(), m_pub.m_n_ninv, L, verify_m);
    const bool fault_ok = limbs_eq_ct(verify_m, m, L);

    if (fault_ok) {
        keel::discard(limbs_to_be_fixed(s, L, out_be));
    } else {
        secure_zero(out_be);
    }

    detail::secure_zero_raw(m, sizeof(m));
    detail::secure_zero_raw(r, sizeof(r));
    detail::secure_zero_raw(r_inv, sizeof(r_inv));
    detail::secure_zero_raw(r_e, sizeof(r_e));
    detail::secure_zero_raw(m_mont, sizeof(m_mont));
    detail::secure_zero_raw(re_mont, sizeof(re_mont));
    detail::secure_zero_raw(m_blind, sizeof(m_blind));
    detail::secure_zero_raw(s_blind, sizeof(s_blind));
    detail::secure_zero_raw(sb_mont, sizeof(sb_mont));
    detail::secure_zero_raw(rinv_mont, sizeof(rinv_mont));
    detail::secure_zero_raw(s, sizeof(s));
    detail::secure_zero_raw(verify_m, sizeof(verify_m));

    return fault_ok ? Error::ok() : Error{ErrorCode::VerificationFailed, 0};
}

// ============================================================================
// RSA Key Generation
// ============================================================================
Result<RsaKeyPair> generate_rsa_keypair(u32 bits, u32 public_exponent) noexcept {
    if (bits < kRsaMinBits || bits > kRsaMaxBits || (bits % 16u) != 0u ||
        public_exponent < 3u || (public_exponent & 1u) == 0u) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    const usize p_bits = as<usize>(bits) / 2u;
    const usize Lp = (p_bits + 63u) / 64u;
    const usize Ln = as<usize>(bits) / 64u;

    u64 p[kRsaMaxPrimeLimbs] = {};
    u64 q[kRsaMaxPrimeLimbs] = {};
    usize p_limbs = 0u;
    usize q_limbs = 0u;

    for (u32 attempt = 0u; attempt < 32u; ++attempt) {
        KEEL_TRY(generate_rsa_prime(p_bits, public_exponent, p, p_limbs));
        KEEL_TRY(generate_rsa_prime(p_bits, public_exponent, q, q_limbs));

        // FIPS 186-5 distance check: top 96 bits of p and q must differ so |p - q| > 2^(p_bits - 100).
        if (p[Lp - 1u] == q[Lp - 1u] && (Lp < 2u || (p[Lp - 2u] >> 32u) == (q[Lp - 2u] >> 32u))) {
            continue;
        }
        // Canonical ordering p > q.
        if (limbs_lt_ct(p, q, Lp) != 0ULL) {
            for (usize i = 0u; i < Lp; ++i) {
                const u64 tmp = p[i];
                p[i] = q[i];
                q[i] = tmp;
            }
        }

        u64 n[kRsaMaxLimbs + 2u] = {};
        limbs_mul(p, Lp, q, Lp, n);
        if (bit_length_u64(n[Ln - 1u]) + (Ln - 1u) * 64u != as<usize>(bits)) {
            detail::secure_zero_raw(n, sizeof(n));
            continue;
        }

        // Compute phi = (p - 1) * (q - 1) and d = e^{-1} mod phi:
        // e * d = 1 + k * phi  =>  k = ((e - 1) * (phi mod e)^{-1}) mod e.
        u64 pm1[kRsaMaxPrimeLimbs] = {};
        u64 qm1[kRsaMaxPrimeLimbs] = {};
        for (usize i = 0u; i < Lp; ++i) {
            pm1[i] = p[i];
            qm1[i] = q[i];
        }
        pm1[0] -= 1ULL;
        qm1[0] -= 1ULL;

        u64 phi[kRsaMaxLimbs + 2u] = {};
        limbs_mul(pm1, Lp, qm1, Lp, phi);
        const u64 phi_mod_e = limbs_div_u32(phi, Ln, public_exponent, nullptr);
        u64 phi_inv_e = 0ULL;
        if (!inv_mod_u64(phi_mod_e, as<u64>(public_exponent), phi_inv_e)) {
            detail::secure_zero_raw(pm1, sizeof(pm1));
            detail::secure_zero_raw(qm1, sizeof(qm1));
            detail::secure_zero_raw(phi, sizeof(phi));
            detail::secure_zero_raw(n, sizeof(n));
            continue;
        }
        const u64 k_mult = ((as<u64>(public_exponent) - 1ULL) * phi_inv_e) % as<u64>(public_exponent);

        // prod = 1 + k_mult * phi (up to Ln + 1 limbs), then d = prod / public_exponent.
        u64 prod[kRsaMaxLimbs + 2u] = {};
        u64 carry = 1ULL;
        for (usize i = 0u; i < Ln; ++i) {
            mul_add_carry(phi[i], k_mult, 0ULL, carry, prod[i], carry);
        }
        prod[Ln] = carry;

        u64 d_wide[kRsaMaxLimbs + 2u] = {};
        const u64 rem_d = limbs_div_u32(prod, Ln + 1u, public_exponent, d_wide);
        detail::secure_zero_raw(prod, sizeof(prod));
        detail::secure_zero_raw(phi, sizeof(phi));
        if (rem_d != 0ULL || d_wide[Ln] != 0ULL) {
            detail::secure_zero_raw(pm1, sizeof(pm1));
            detail::secure_zero_raw(qm1, sizeof(qm1));
            detail::secure_zero_raw(d_wide, sizeof(d_wide));
            detail::secure_zero_raw(n, sizeof(n));
            continue;
        }

        const usize n_bytes = as<usize>(bits) / 8u;
        const usize p_bytes = p_bits / 8u;
        u8 n_be[kRsaMaxBytes] = {};
        u8 d_be[kRsaMaxBytes] = {};
        u8 p_be[kRsaMaxBytes / 2u] = {};
        u8 q_be[kRsaMaxBytes / 2u] = {};
        u8 e_be[4] = {
            as<u8>((public_exponent >> 24u) & 0xFFu),
            as<u8>((public_exponent >> 16u) & 0xFFu),
            as<u8>((public_exponent >> 8u) & 0xFFu),
            as<u8>(public_exponent & 0xFFu),
        };
        keel::discard(limbs_to_be_fixed(n, Ln, MutByteRef(n_be, n_bytes)));
        keel::discard(limbs_to_be_fixed(d_wide, Ln, MutByteRef(d_be, n_bytes)));
        keel::discard(limbs_to_be_fixed(p, Lp, MutByteRef(p_be, p_bytes)));
        keel::discard(limbs_to_be_fixed(q, Lp, MutByteRef(q_be, p_bytes)));

        detail::secure_zero_raw(pm1, sizeof(pm1));
        detail::secure_zero_raw(qm1, sizeof(qm1));
        detail::secure_zero_raw(d_wide, sizeof(d_wide));
        detail::secure_zero_raw(n, sizeof(n));

        RsaKeyPair kp{};
        const Error init_err = kp.private_key.init(
            ByteRef(n_be, n_bytes),
            ByteRef(e_be, 4u),
            ByteRef(d_be, n_bytes),
            ByteRef(p_be, p_bytes),
            ByteRef(q_be, p_bytes));
        detail::secure_zero_raw(d_be, sizeof(d_be));
        detail::secure_zero_raw(p_be, sizeof(p_be));
        detail::secure_zero_raw(q_be, sizeof(q_be));
        detail::secure_zero_raw(p, sizeof(p));
        detail::secure_zero_raw(q, sizeof(q));

        if (init_err.is_err()) {
            return init_err;
        }
        kp.public_key = kp.private_key.public_key();
        return kp;
    }

    detail::secure_zero_raw(p, sizeof(p));
    detail::secure_zero_raw(q, sizeof(q));
    return Error{ErrorCode::NotConverged, 0};
}

// ============================================================================
// RSASSA-PKCS1-v1_5 (RFC 8017 §8.2)
// ============================================================================
Error rsa_sign_pkcs1_v15_digest_into(const RsaPrivateKey& key,
                                     DigestAlgorithm hash_alg,
                                     ByteRef digest,
                                     MutByteRef sig_out) noexcept {
    if (!key.valid() || !is_supported_rsa_hash(hash_alg)) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    const usize hlen = digest_output_size(hash_alg);
    const ByteRef di = pkcs1_digest_info_prefix(hash_alg);
    const usize k = key.modulus_bytes();
    if (digest.size() != hlen || sig_out.size() != k) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    const usize t_len = di.size() + hlen;
    if (k < t_len + 11u) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    u8 em[kRsaMaxBytes] = {};
    em[0] = 0x00u;
    em[1] = 0x01u;
    const usize ps_len = k - t_len - 3u;
    for (usize i = 0u; i < ps_len; ++i) {
        em[2u + i] = 0xFFu;
    }
    em[2u + ps_len] = 0x00u;
    mem_copy(em + 3u + ps_len, di.data(), di.size());
    mem_copy(em + 3u + ps_len + di.size(), digest.data(), hlen);

    const Error err = key.raw_private(ByteRef(em, k), sig_out);
    detail::secure_zero_raw(em, k);
    return err;
}

Error rsa_sign_pkcs1_v15_into(const RsaPrivateKey& key,
                              DigestAlgorithm hash_alg,
                              ByteRef message,
                              MutByteRef sig_out) noexcept {
    if (!is_supported_rsa_hash(hash_alg)) {
        return Error{ErrorCode::NotSupported, 0};
    }
    const usize hlen = digest_output_size(hash_alg);
    u8 hash[kMaxDigestSize] = {};
    Digest d(hash_alg);
    d.update(message);
    keel::discard(d.finalize_into(MutByteRef(hash, hlen)));
    const Error err = rsa_sign_pkcs1_v15_digest_into(key, hash_alg, ByteRef(hash, hlen), sig_out);
    detail::secure_zero_raw(hash, sizeof(hash));
    return err;
}

Result<Array<u8>> rsa_sign_pkcs1_v15(const RsaPrivateKey& key,
                                     DigestAlgorithm hash_alg,
                                     ByteRef message,
                                     Allocator* alloc) {
    if (!key.valid()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    Array<u8> sig(alloc);
    sig.resize(key.modulus_bytes());
    KEEL_TRY(rsa_sign_pkcs1_v15_into(key, hash_alg, message, sig.as_mut_ref()));
    return sig;
}

Error rsa_verify_pkcs1_v15_digest(const RsaPublicKey& key,
                                  DigestAlgorithm hash_alg,
                                  ByteRef digest,
                                  ByteRef signature) noexcept {
    if (!key.valid() || !is_supported_rsa_hash(hash_alg)) {
        return Error{ErrorCode::VerificationFailed, 0};
    }
    const usize hlen = digest_output_size(hash_alg);
    const ByteRef di = pkcs1_digest_info_prefix(hash_alg);
    const usize k = key.modulus_bytes();
    const usize t_len = di.size() + hlen;
    if (digest.size() != hlen || signature.size() != k || k < t_len + 11u) {
        return Error{ErrorCode::VerificationFailed, 0};
    }

    u8 em[kRsaMaxBytes] = {};
    if (key.raw_public(signature, MutByteRef(em, k)).is_err()) {
        return Error{ErrorCode::VerificationFailed, 0};
    }

    u8 expected[kRsaMaxBytes] = {};
    expected[0] = 0x00u;
    expected[1] = 0x01u;
    const usize ps_len = k - t_len - 3u;
    for (usize i = 0u; i < ps_len; ++i) {
        expected[2u + i] = 0xFFu;
    }
    expected[2u + ps_len] = 0x00u;
    mem_copy(expected + 3u + ps_len, di.data(), di.size());
    mem_copy(expected + 3u + ps_len + di.size(), digest.data(), hlen);

    return ct_equal(ByteRef(em, k), ByteRef(expected, k))
               ? Error::ok()
               : Error{ErrorCode::VerificationFailed, 0};
}

Error rsa_verify_pkcs1_v15(const RsaPublicKey& key,
                           DigestAlgorithm hash_alg,
                           ByteRef message,
                           ByteRef signature) noexcept {
    if (!is_supported_rsa_hash(hash_alg)) {
        return Error{ErrorCode::NotSupported, 0};
    }
    const usize hlen = digest_output_size(hash_alg);
    u8 hash[kMaxDigestSize] = {};
    Digest d(hash_alg);
    d.update(message);
    keel::discard(d.finalize_into(MutByteRef(hash, hlen)));
    return rsa_verify_pkcs1_v15_digest(key, hash_alg, ByteRef(hash, hlen), signature);
}

// ============================================================================
// RSASSA-PSS (RFC 8017 §8.1)
// ============================================================================
Error rsa_sign_pss_into(const RsaPrivateKey& key,
                        DigestAlgorithm hash_alg,
                        DigestAlgorithm mgf1_hash_alg,
                        u32 salt_len,
                        ByteRef message,
                        MutByteRef sig_out) noexcept {
    if (!key.valid() || !is_supported_rsa_hash(hash_alg) || !is_supported_rsa_hash(mgf1_hash_alg)) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    const usize k = key.modulus_bytes();
    if (sig_out.size() != k) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    const usize hlen = digest_output_size(hash_alg);
    const usize em_bits = key.modulus_bits() - 1u;
    const usize em_len = (em_bits + 7u) / 8u;
    if (em_len < hlen + 2u) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    usize slen = 0u;
    if (salt_len == kRsaPssSaltLenHash) {
        slen = hlen;
    } else if (salt_len == kRsaPssSaltLenMax) {
        slen = em_len - hlen - 2u;
    } else {
        slen = as<usize>(salt_len);
    }
    if (em_len < hlen + slen + 2u) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    u8 mhash[kMaxDigestSize] = {};
    {
        Digest d(hash_alg);
        d.update(message);
        keel::discard(d.finalize_into(MutByteRef(mhash, hlen)));
    }

    u8 salt[kRsaMaxBytes] = {};
    if (slen > 0u) {
        KEEL_TRY(random_bytes(MutByteRef(salt, slen)));
    }

    const u8 zeros8[8] = {};
    u8 h[kMaxDigestSize] = {};
    {
        Digest d(hash_alg);
        d.update(ByteRef(zeros8, 8u));
        d.update(ByteRef(mhash, hlen));
        if (slen > 0u) {
            d.update(ByteRef(salt, slen));
        }
        keel::discard(d.finalize_into(MutByteRef(h, hlen)));
    }

    u8 em_full[kRsaMaxBytes] = {};
    const usize em_offset = k - em_len; // 1 when (mod_bits - 1) % 8 == 0, 0 otherwise
    u8* em = em_full + em_offset;

    const usize db_len = em_len - hlen - 1u;
    const usize ps_len = db_len - slen - 1u;
    em[ps_len] = 0x01u;
    if (slen > 0u) {
        mem_copy(em + ps_len + 1u, salt, slen);
    }
    mgf1_xor(mgf1_hash_alg, ByteRef(h, hlen), MutByteRef(em, db_len));

    const usize top_unused = em_len * 8u - em_bits;
    const u8 top_mask = as<u8>(0xFFu >> top_unused);
    em[0] = as<u8>(em[0] & top_mask);
    mem_copy(em + db_len, h, hlen);
    em[em_len - 1u] = 0xBCu;

    const Error err = key.raw_private(ByteRef(em_full, k), sig_out);
    detail::secure_zero_raw(salt, sizeof(salt));
    detail::secure_zero_raw(mhash, sizeof(mhash));
    detail::secure_zero_raw(h, sizeof(h));
    detail::secure_zero_raw(em_full, sizeof(em_full));
    return err;
}

Result<Array<u8>> rsa_sign_pss(const RsaPrivateKey& key,
                               DigestAlgorithm hash_alg,
                               ByteRef message,
                               u32 salt_len,
                               Allocator* alloc) {
    if (!key.valid()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    Array<u8> sig(alloc);
    sig.resize(key.modulus_bytes());
    KEEL_TRY(rsa_sign_pss_into(key, hash_alg, hash_alg, salt_len, message, sig.as_mut_ref()));
    return sig;
}

Error rsa_verify_pss(const RsaPublicKey& key,
                     DigestAlgorithm hash_alg,
                     DigestAlgorithm mgf1_hash_alg,
                     u32 salt_len,
                     ByteRef message,
                     ByteRef signature) noexcept {
    if (!key.valid() || !is_supported_rsa_hash(hash_alg) || !is_supported_rsa_hash(mgf1_hash_alg)) {
        return Error{ErrorCode::VerificationFailed, 0};
    }
    const usize k = key.modulus_bytes();
    if (signature.size() != k) {
        return Error{ErrorCode::VerificationFailed, 0};
    }

    const usize hlen = digest_output_size(hash_alg);
    const usize em_bits = key.modulus_bits() - 1u;
    const usize em_len = (em_bits + 7u) / 8u;
    if (em_len < hlen + 2u) {
        return Error{ErrorCode::VerificationFailed, 0};
    }

    usize slen = 0u;
    if (salt_len == kRsaPssSaltLenHash) {
        slen = hlen;
    } else if (salt_len == kRsaPssSaltLenMax) {
        slen = em_len - hlen - 2u;
    } else {
        slen = as<usize>(salt_len);
    }
    if (em_len < hlen + slen + 2u) {
        return Error{ErrorCode::VerificationFailed, 0};
    }

    u8 em_full[kRsaMaxBytes] = {};
    if (key.raw_public(signature, MutByteRef(em_full, k)).is_err()) {
        return Error{ErrorCode::VerificationFailed, 0};
    }

    const usize em_offset = k - em_len;
    for (usize i = 0u; i < em_offset; ++i) {
        if (em_full[i] != 0x00u) {
            return Error{ErrorCode::VerificationFailed, 0};
        }
    }
    u8* em = em_full + em_offset;
    if (em[em_len - 1u] != 0xBCu) {
        return Error{ErrorCode::VerificationFailed, 0};
    }

    const usize top_unused = em_len * 8u - em_bits;
    const u8 top_mask = as<u8>(0xFFu >> top_unused);
    if ((em[0] & as<u8>(~top_mask)) != 0u) {
        return Error{ErrorCode::VerificationFailed, 0};
    }

    const usize db_len = em_len - hlen - 1u;
    const ByteRef h(em + db_len, hlen);
    mgf1_xor(mgf1_hash_alg, h, MutByteRef(em, db_len));
    em[0] = as<u8>(em[0] & top_mask);

    const usize ps_end = db_len - slen - 1u;
    for (usize i = 0u; i < ps_end; ++i) {
        if (em[i] != 0x00u) {
            return Error{ErrorCode::VerificationFailed, 0};
        }
    }
    if (em[ps_end] != 0x01u) {
        return Error{ErrorCode::VerificationFailed, 0};
    }
    const ByteRef salt(em + ps_end + 1u, slen);

    u8 mhash[kMaxDigestSize] = {};
    {
        Digest d1(hash_alg);
        d1.update(message);
        keel::discard(d1.finalize_into(MutByteRef(mhash, hlen)));
    }
    const u8 zeros8[8] = {};
    u8 h2[kMaxDigestSize] = {};
    {
        Digest d2(hash_alg);
        d2.update(ByteRef(zeros8, 8u));
        d2.update(ByteRef(mhash, hlen));
        if (slen > 0u) {
            d2.update(salt);
        }
        keel::discard(d2.finalize_into(MutByteRef(h2, hlen)));
    }

    return ct_equal(h, ByteRef(h2, hlen)) ? Error::ok() : Error{ErrorCode::VerificationFailed, 0};
}

Error rsa_verify_pss(const RsaPublicKey& key,
                     DigestAlgorithm hash_alg,
                     u32 salt_len,
                     ByteRef message,
                     ByteRef signature) noexcept {
    return rsa_verify_pss(key, hash_alg, hash_alg, salt_len, message, signature);
}

// ============================================================================
// RSAES-PKCS1-v1_5 (RFC 8017 §7.2 — Constant-time Bleichenbacher-safe decrypt)
// ============================================================================
Error rsa_encrypt_pkcs1_v15_into(const RsaPublicKey& key,
                                 ByteRef plaintext,
                                 MutByteRef ciphertext_out) noexcept {
    if (!key.valid()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    const usize k = key.modulus_bytes();
    if (ciphertext_out.size() != k || plaintext.size() + 11u > k) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    u8 em[kRsaMaxBytes] = {};
    em[0] = 0x00u;
    em[1] = 0x02u;
    const usize ps_len = k - plaintext.size() - 3u;
    usize filled = 0u;
    u8 rnd[64] = {};
    while (filled < ps_len) {
        if (random_bytes(MutByteRef(rnd, sizeof(rnd))).is_err()) {
            detail::secure_zero_raw(em, sizeof(em));
            detail::secure_zero_raw(rnd, sizeof(rnd));
            return Error{ErrorCode::IoError, 0};
        }
        for (usize i = 0u; i < sizeof(rnd) && filled < ps_len; ++i) {
            if (rnd[i] != 0u) {
                em[2u + filled] = rnd[i];
                ++filled;
            }
        }
    }
    detail::secure_zero_raw(rnd, sizeof(rnd));
    em[2u + ps_len] = 0x00u;
    if (!plaintext.empty()) {
        mem_copy(em + 3u + ps_len, plaintext.data(), plaintext.size());
    }

    const Error err = key.raw_public(ByteRef(em, k), ciphertext_out);
    detail::secure_zero_raw(em, sizeof(em));
    return err;
}

Result<Array<u8>> rsa_encrypt_pkcs1_v15(const RsaPublicKey& key,
                                        ByteRef plaintext,
                                        Allocator* alloc) {
    if (!key.valid()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    Array<u8> ct(alloc);
    ct.resize(key.modulus_bytes());
    KEEL_TRY(rsa_encrypt_pkcs1_v15_into(key, plaintext, ct.as_mut_ref()));
    return ct;
}

Error rsa_decrypt_pkcs1_v15_into(const RsaPrivateKey& key,
                                 ByteRef ciphertext,
                                 MutByteRef out_buf,
                                 usize& out_len) noexcept {
    out_len = 0u;
    if (!key.valid()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    const usize k = key.modulus_bytes();
    if (ciphertext.size() != k || out_buf.size() < k) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    u8 em[kRsaMaxBytes] = {};
    if (key.raw_private(ciphertext, MutByteRef(em, k)).is_err()) {
        detail::secure_zero_raw(em, sizeof(em));
        return Error{ErrorCode::VerificationFailed, 0};
    }

    // Constant-time scan over EM = 0x00 || 0x02 || PS (>= 8 non-zero bytes) || 0x00 || M.
    u64 first_zero_found = 0ULL; // 0xFFFFFFFFFFFFFFFF once first 0x00 in em[2..] is seen
    u64 sep_idx = 0ULL;
    for (usize i = 2u; i < k; ++i) {
        const u64 is_z = ct_eq_u64_mask(as<u64>(em[i]), 0ULL);
        const u64 is_first = is_z & ~first_zero_found;
        sep_idx = ct_select_u64(is_first, as<u64>(i), sep_idx);
        first_zero_found |= is_z;
    }

    const u64 ok_b0 = ct_eq_u64_mask(as<u64>(em[0]), 0x00ULL);
    const u64 ok_b1 = ct_eq_u64_mask(as<u64>(em[1]), 0x02ULL);
    // PS length is sep_idx - 2, must be >= 8  =>  sep_idx >= 10 (i.e. !(sep_idx < 10)).
    const u64 sep_ge_10 = (sep_idx >= 10ULL) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL;
    const u64 valid_mask = ok_b0 & ok_b1 & first_zero_found & sep_ge_10;

    // Constant-time shift/copy of plaintext em[msg_start .. k - 1] into out_buf[0 .. msg_len - 1]
    // using O(k log k) barrel shift so memory indices never depend on `sep_idx`.
    const u64 msg_start = ct_select_u64(valid_mask, sep_idx + 1ULL, as<u64>(k));
    u8 shifted[kRsaMaxBytes] = {};
    for (usize i = 0u; i < k; ++i) {
        shifted[i] = em[i];
    }
    for (usize bit = 0u; bit < 10u; ++bit) {
        const usize step = as<usize>(1u) << bit;
        const u8 shift_mask = as<u8>(0u - as<u8>((msg_start >> bit) & 1ULL));
        for (usize i = 0u; i < k; ++i) {
            const u8 src = (i + step < k) ? shifted[i + step] : 0u;
            shifted[i] = ct_select_u8(shift_mask, src, shifted[i]);
        }
    }
    for (usize i = 0u; i < k; ++i) {
        out_buf[i] = as<u8>(shifted[i] & as<u8>(valid_mask & 0xFFULL));
    }

    detail::secure_zero_raw(em, sizeof(em));
    detail::secure_zero_raw(shifted, sizeof(shifted));

    if (valid_mask == 0ULL) {
        return Error{ErrorCode::VerificationFailed, 0};
    }
    out_len = k - as<usize>(msg_start);
    return Error::ok();
}

Result<Array<u8>> rsa_decrypt_pkcs1_v15(const RsaPrivateKey& key,
                                        ByteRef ciphertext,
                                        Allocator* alloc) {
    if (!key.valid()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    Array<u8> buf(alloc);
    buf.resize(key.modulus_bytes());
    usize msg_len = 0u;
    const Error err = rsa_decrypt_pkcs1_v15_into(key, ciphertext, buf.as_mut_ref(), msg_len);
    if (err.is_err()) {
        secure_zero(buf.as_mut_ref());
        return err;
    }
    buf.resize(msg_len);
    return buf;
}

// ============================================================================
// RSAES-OAEP (RFC 8017 §7.1 — Constant-time Manger-safe decrypt)
// ============================================================================
Error rsa_encrypt_oaep_into(const RsaPublicKey& key,
                            DigestAlgorithm hash_alg,
                            DigestAlgorithm mgf1_hash_alg,
                            ByteRef label,
                            ByteRef plaintext,
                            MutByteRef ciphertext_out) noexcept {
    if (!key.valid() || !is_supported_rsa_hash(hash_alg) || !is_supported_rsa_hash(mgf1_hash_alg)) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    const usize k = key.modulus_bytes();
    const usize hlen = digest_output_size(hash_alg);
    if (ciphertext_out.size() != k || k < 2u * hlen + 2u || plaintext.size() > k - 2u * hlen - 2u) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    u8 em[kRsaMaxBytes] = {};
    // EM = 0x00 || maskedSeed (hlen) || maskedDB (k - hlen - 1)
    // DB = lHash (hlen) || PS (zeros) || 0x01 || M
    u8* seed = em + 1u;
    u8* db = em + 1u + hlen;
    const usize db_len = k - hlen - 1u;

    {
        Digest d(hash_alg);
        if (!label.empty()) {
            d.update(label);
        }
        keel::discard(d.finalize_into(MutByteRef(db, hlen)));
    }
    const usize sep_pos = db_len - plaintext.size() - 1u;
    db[sep_pos] = 0x01u;
    if (!plaintext.empty()) {
        mem_copy(db + sep_pos + 1u, plaintext.data(), plaintext.size());
    }

    if (random_bytes(MutByteRef(seed, hlen)).is_err()) {
        detail::secure_zero_raw(em, sizeof(em));
        return Error{ErrorCode::IoError, 0};
    }
    mgf1_xor(mgf1_hash_alg, ByteRef(seed, hlen), MutByteRef(db, db_len));
    mgf1_xor(mgf1_hash_alg, ByteRef(db, db_len), MutByteRef(seed, hlen));

    const Error err = key.raw_public(ByteRef(em, k), ciphertext_out);
    detail::secure_zero_raw(em, sizeof(em));
    return err;
}

Result<Array<u8>> rsa_encrypt_oaep(const RsaPublicKey& key,
                                   DigestAlgorithm hash_alg,
                                   DigestAlgorithm mgf1_hash_alg,
                                   ByteRef label,
                                   ByteRef plaintext,
                                   Allocator* alloc) {
    if (!key.valid()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    Array<u8> ct(alloc);
    ct.resize(key.modulus_bytes());
    KEEL_TRY(rsa_encrypt_oaep_into(key, hash_alg, mgf1_hash_alg, label, plaintext, ct.as_mut_ref()));
    return ct;
}

Error rsa_decrypt_oaep_into(const RsaPrivateKey& key,
                            DigestAlgorithm hash_alg,
                            DigestAlgorithm mgf1_hash_alg,
                            ByteRef label,
                            ByteRef ciphertext,
                            MutByteRef out_buf,
                            usize& out_len) noexcept {
    out_len = 0u;
    if (!key.valid() || !is_supported_rsa_hash(hash_alg) || !is_supported_rsa_hash(mgf1_hash_alg)) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    const usize k = key.modulus_bytes();
    const usize hlen = digest_output_size(hash_alg);
    if (ciphertext.size() != k || out_buf.size() < k || k < 2u * hlen + 2u) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    u8 em[kRsaMaxBytes] = {};
    if (key.raw_private(ciphertext, MutByteRef(em, k)).is_err()) {
        detail::secure_zero_raw(em, sizeof(em));
        return Error{ErrorCode::VerificationFailed, 0};
    }

    u8* seed = em + 1u;
    u8* db = em + 1u + hlen;
    const usize db_len = k - hlen - 1u;

    mgf1_xor(mgf1_hash_alg, ByteRef(db, db_len), MutByteRef(seed, hlen));
    mgf1_xor(mgf1_hash_alg, ByteRef(seed, hlen), MutByteRef(db, db_len));

    u8 lhash[kMaxDigestSize] = {};
    {
        Digest d(hash_alg);
        if (!label.empty()) {
            d.update(label);
        }
        keel::discard(d.finalize_into(MutByteRef(lhash, hlen)));
    }

    // Constant-time checks: em[0] == 0, db[0..hlen-1] == lhash, and db[hlen..] == 0x00* || 0x01 || M.
    u64 lhash_diff = 0ULL;
    for (usize i = 0u; i < hlen; ++i) {
        lhash_diff |= as<u64>(db[i] ^ lhash[i]);
    }
    const u64 ok_y = ct_eq_u64_mask(as<u64>(em[0]), 0ULL);
    const u64 ok_lhash = ct_eq_u64_mask(lhash_diff, 0ULL);

    u64 seen_nonzero = 0ULL;
    u64 sep_is_one = 0ULL;
    u64 sep_idx = 0ULL;
    for (usize i = hlen; i < db_len; ++i) {
        const u64 b = as<u64>(db[i]);
        const u64 is_nz = 0ULL - ct_nonzero_u64(b);
        const u64 is_first_nz = is_nz & ~seen_nonzero;
        sep_idx = ct_select_u64(is_first_nz, as<u64>(i), sep_idx);
        sep_is_one |= (is_first_nz & ct_eq_u64_mask(b, 0x01ULL));
        seen_nonzero |= is_nz;
    }

    const u64 valid_mask = ok_y & ok_lhash & seen_nonzero & sep_is_one;
    const u64 msg_start = ct_select_u64(valid_mask, sep_idx + 1ULL, as<u64>(db_len));

    u8 shifted[kRsaMaxBytes] = {};
    for (usize i = 0u; i < db_len; ++i) {
        shifted[i] = db[i];
    }
    for (usize bit = 0u; bit < 10u; ++bit) {
        const usize step = as<usize>(1u) << bit;
        const u8 shift_mask = as<u8>(0u - as<u8>((msg_start >> bit) & 1ULL));
        for (usize i = 0u; i < db_len; ++i) {
            const u8 src = (i + step < db_len) ? shifted[i + step] : 0u;
            shifted[i] = ct_select_u8(shift_mask, src, shifted[i]);
        }
    }
    for (usize i = 0u; i < db_len; ++i) {
        out_buf[i] = as<u8>(shifted[i] & as<u8>(valid_mask & 0xFFULL));
    }

    detail::secure_zero_raw(em, sizeof(em));
    detail::secure_zero_raw(lhash, sizeof(lhash));
    detail::secure_zero_raw(shifted, sizeof(shifted));

    if (valid_mask == 0ULL) {
        return Error{ErrorCode::VerificationFailed, 0};
    }
    out_len = db_len - as<usize>(msg_start);
    return Error::ok();
}

Result<Array<u8>> rsa_decrypt_oaep(const RsaPrivateKey& key,
                                   DigestAlgorithm hash_alg,
                                   DigestAlgorithm mgf1_hash_alg,
                                   ByteRef label,
                                   ByteRef ciphertext,
                                   Allocator* alloc) {
    if (!key.valid()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    Array<u8> buf(alloc);
    buf.resize(key.modulus_bytes());
    usize msg_len = 0u;
    const Error err = rsa_decrypt_oaep_into(key, hash_alg, mgf1_hash_alg, label, ciphertext, buf.as_mut_ref(), msg_len);
    if (err.is_err()) {
        secure_zero(buf.as_mut_ref());
        return err;
    }
    buf.resize(msg_len);
    return buf;
}

} // namespace keel::crypto
