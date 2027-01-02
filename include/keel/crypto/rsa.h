#pragma once

#include "keel/array.h"
#include "keel/core.h"
#include "keel/crypto/digest.h"
#include "keel/error.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/static_array.h"

namespace keel::crypto {

inline constexpr usize kRsaMinBits = 1024u;
inline constexpr usize kRsaMaxBits = 4096u;
inline constexpr usize kRsaMinBytes = kRsaMinBits / 8u;
inline constexpr usize kRsaMaxBytes = kRsaMaxBits / 8u;
inline constexpr usize kRsaMaxLimbs = kRsaMaxBits / 64u;        // 64 limbs (4096 bits)
inline constexpr usize kRsaMaxPrimeLimbs = kRsaMaxLimbs / 2u + 2u; // 34 limbs (allows unbalanced primes)
inline constexpr u32 kRsaPssSaltLenHash = 0xFFFFFFFFu;          // Salt length == digest output size
inline constexpr u32 kRsaPssSaltLenMax = 0xFFFFFFFEu;           // Maximum salt length fitting key

// ---------------------------------------------------------------------------
// Stack-resident RSA Public Key (1024..4096 bits, zero heap allocations).
// Precomputes Montgomery constants (R^2 mod n, -n^{-1} mod 2^64) on init.
// ---------------------------------------------------------------------------
class RsaPublicKey {
public:
    RsaPublicKey() noexcept = default;

    [[nodiscard]] static Result<RsaPublicKey> from_components(ByteRef n_be, ByteRef e_be) noexcept;

    [[nodiscard]] Error init(ByteRef n_be, ByteRef e_be) noexcept;

    [[nodiscard]] bool valid() const noexcept { return m_mod_bits >= kRsaMinBits; }
    [[nodiscard]] usize modulus_bits() const noexcept { return m_mod_bits; }
    [[nodiscard]] usize modulus_bytes() const noexcept { return (m_mod_bits + 7u) / 8u; }

    // Exports unsigned big-endian modulus `n` (exactly `modulus_bytes()` bytes) and minimal big-endian `e`.
    [[nodiscard]] Error export_modulus_be(MutByteRef out) const noexcept;
    [[nodiscard]] Array<u8> modulus_be(Allocator* alloc = nullptr) const;
    [[nodiscard]] Array<u8> exponent_be(Allocator* alloc = nullptr) const;

    // Raw public operation: out_be = (in_be ^ e) mod n (RFC 8017 RSAVP1 / RSAEP).
    // Requires in_be.size() == modulus_bytes(), out_be.size() == modulus_bytes(), and in < n.
    [[nodiscard]] Error raw_public(ByteRef in_be, MutByteRef out_be) const noexcept;

private:
    friend class RsaPrivateKey;

    StaticArray<u64, kRsaMaxLimbs> m_n{};
    StaticArray<u64, kRsaMaxLimbs> m_r2_n{};
    StaticArray<u64, kRsaMaxLimbs> m_e{};
    u64 m_n_ninv = 0ULL;
    usize m_n_limbs = 0u;
    usize m_e_bits = 0u;
    usize m_mod_bits = 0u;
};

// ---------------------------------------------------------------------------
// Move-only stack-resident RSA Private Key (1024..4096 bits, zero heap allocations).
// Executes constant-time Montgomery exponentiation with multiplicative CSPRNG
// blinding, Chinese Remainder Theorem (CRT), and mandatory Bellcore fault check
// (s^e mod n == m). Securely wipes all secret limbs on destruction and move.
// ---------------------------------------------------------------------------
class RsaPrivateKey {
public:
    RsaPrivateKey() noexcept = default;
    ~RsaPrivateKey() noexcept;

    RsaPrivateKey(const RsaPrivateKey&) = delete;
    RsaPrivateKey& operator=(const RsaPrivateKey&) = delete;
    RsaPrivateKey(RsaPrivateKey&& other) noexcept;
    RsaPrivateKey& operator=(RsaPrivateKey&& other) noexcept;

    // Initializes from full CRT components (p, q, dp, dq, qinv) or minimal (n, e, d).
    // If p and q are supplied without dp/dq/qinv, CRT exponents/inverse may also be passed explicitly;
    // when p/q are empty, falls back to constant-time full-width exponentiation m^d mod n.
    [[nodiscard]] static Result<RsaPrivateKey> from_components(
        ByteRef n_be,
        ByteRef e_be,
        ByteRef d_be,
        ByteRef p_be = {},
        ByteRef q_be = {},
        ByteRef dp_be = {},
        ByteRef dq_be = {},
        ByteRef qinv_be = {}) noexcept;

    [[nodiscard]] Error init(
        ByteRef n_be,
        ByteRef e_be,
        ByteRef d_be,
        ByteRef p_be = {},
        ByteRef q_be = {},
        ByteRef dp_be = {},
        ByteRef dq_be = {},
        ByteRef qinv_be = {}) noexcept;

    void clear() noexcept;

    [[nodiscard]] bool valid() const noexcept { return m_pub.valid() && m_d_limbs > 0u; }
    [[nodiscard]] bool has_crt() const noexcept { return m_has_crt; }
    [[nodiscard]] usize modulus_bits() const noexcept { return m_pub.modulus_bits(); }
    [[nodiscard]] usize modulus_bytes() const noexcept { return m_pub.modulus_bytes(); }
    [[nodiscard]] const RsaPublicKey& public_key() const noexcept { return m_pub; }

    // Exports big-endian secret components (caller must `secure_zero` returned buffers when done).
    [[nodiscard]] Array<u8> private_exponent_be(Allocator* alloc = nullptr) const;
    [[nodiscard]] Array<u8> prime_p_be(Allocator* alloc = nullptr) const;
    [[nodiscard]] Array<u8> prime_q_be(Allocator* alloc = nullptr) const;
    [[nodiscard]] Array<u8> crt_dp_be(Allocator* alloc = nullptr) const;
    [[nodiscard]] Array<u8> crt_dq_be(Allocator* alloc = nullptr) const;
    [[nodiscard]] Array<u8> crt_qinv_be(Allocator* alloc = nullptr) const;

    // Raw private operation: out_be = (in_be ^ d) mod n (RFC 8017 RSASP1 / RSADP)
    // with multiplicative blinding and s^e mod n == in_be fault verification.
    [[nodiscard]] Error raw_private(ByteRef in_be, MutByteRef out_be) const noexcept;

private:
    RsaPublicKey m_pub{};
    StaticArray<u64, kRsaMaxLimbs> m_d{};
    usize m_d_limbs = 0u;

    bool m_has_crt = false;
    usize m_p_limbs = 0u;
    usize m_q_limbs = 0u;
    u64 m_p_ninv = 0ULL;
    u64 m_q_ninv = 0ULL;
    StaticArray<u64, kRsaMaxPrimeLimbs> m_p{};
    StaticArray<u64, kRsaMaxPrimeLimbs> m_r2_p{};
    StaticArray<u64, kRsaMaxPrimeLimbs> m_dp{};
    StaticArray<u64, kRsaMaxPrimeLimbs> m_q{};
    StaticArray<u64, kRsaMaxPrimeLimbs> m_r2_q{};
    StaticArray<u64, kRsaMaxPrimeLimbs> m_dq{};
    StaticArray<u64, kRsaMaxPrimeLimbs> m_qinv{};
};

struct RsaKeyPair {
    RsaPrivateKey private_key{};
    RsaPublicKey public_key{};
};

// Generates an RSA keypair (`bits` in [1024, 4096], even multiple of 16; default 2048, e = 65537).
[[nodiscard]] Result<RsaKeyPair> generate_rsa_keypair(u32 bits = 2048u,
                                                      u32 public_exponent = 65537u) noexcept;

// ---------------------------------------------------------------------------
// RSASSA-PKCS1-v1_5 (RFC 8017 §8.2) — supports SHA-1, SHA-224, SHA-256, SHA-384, SHA-512
// ---------------------------------------------------------------------------
[[nodiscard]] Error rsa_sign_pkcs1_v15_into(const RsaPrivateKey& key,
                                            DigestAlgorithm hash_alg,
                                            ByteRef message,
                                            MutByteRef sig_out) noexcept;
[[nodiscard]] Error rsa_sign_pkcs1_v15_digest_into(const RsaPrivateKey& key,
                                                   DigestAlgorithm hash_alg,
                                                   ByteRef digest,
                                                   MutByteRef sig_out) noexcept;
[[nodiscard]] Result<Array<u8>> rsa_sign_pkcs1_v15(const RsaPrivateKey& key,
                                                   DigestAlgorithm hash_alg,
                                                   ByteRef message,
                                                   Allocator* alloc = nullptr);

[[nodiscard]] Error rsa_verify_pkcs1_v15(const RsaPublicKey& key,
                                         DigestAlgorithm hash_alg,
                                         ByteRef message,
                                         ByteRef signature) noexcept;
[[nodiscard]] Error rsa_verify_pkcs1_v15_digest(const RsaPublicKey& key,
                                                DigestAlgorithm hash_alg,
                                                ByteRef digest,
                                                ByteRef signature) noexcept;

// ---------------------------------------------------------------------------
// RSASSA-PSS (RFC 8017 §8.1) — configurable hash, MGF1 hash, and salt length
// ---------------------------------------------------------------------------
[[nodiscard]] Error rsa_sign_pss_into(const RsaPrivateKey& key,
                                      DigestAlgorithm hash_alg,
                                      DigestAlgorithm mgf1_hash_alg,
                                      u32 salt_len,
                                      ByteRef message,
                                      MutByteRef sig_out) noexcept;
[[nodiscard]] Result<Array<u8>> rsa_sign_pss(const RsaPrivateKey& key,
                                             DigestAlgorithm hash_alg,
                                             ByteRef message,
                                             u32 salt_len = kRsaPssSaltLenHash,
                                             Allocator* alloc = nullptr);

[[nodiscard]] Error rsa_verify_pss(const RsaPublicKey& key,
                                   DigestAlgorithm hash_alg,
                                   DigestAlgorithm mgf1_hash_alg,
                                   u32 salt_len,
                                   ByteRef message,
                                   ByteRef signature) noexcept;
[[nodiscard]] Error rsa_verify_pss(const RsaPublicKey& key,
                                   DigestAlgorithm hash_alg,
                                   u32 salt_len,
                                   ByteRef message,
                                   ByteRef signature) noexcept;

// ---------------------------------------------------------------------------
// RSAES-PKCS1-v1_5 (RFC 8017 §7.2) — constant-time Bleichenbacher-resistant unpadding
// ---------------------------------------------------------------------------
[[nodiscard]] Error rsa_encrypt_pkcs1_v15_into(const RsaPublicKey& key,
                                               ByteRef plaintext,
                                               MutByteRef ciphertext_out) noexcept;
[[nodiscard]] Result<Array<u8>> rsa_encrypt_pkcs1_v15(const RsaPublicKey& key,
                                                      ByteRef plaintext,
                                                      Allocator* alloc = nullptr);

// Writes decrypted plaintext into `out_buf` (must have size >= key.modulus_bytes()) and sets `out_len`.
[[nodiscard]] Error rsa_decrypt_pkcs1_v15_into(const RsaPrivateKey& key,
                                               ByteRef ciphertext,
                                               MutByteRef out_buf,
                                               usize& out_len) noexcept;
[[nodiscard]] Result<Array<u8>> rsa_decrypt_pkcs1_v15(const RsaPrivateKey& key,
                                                      ByteRef ciphertext,
                                                      Allocator* alloc = nullptr);

// ---------------------------------------------------------------------------
// RSAES-OAEP (RFC 8017 §7.1) — constant-time Manger-resistant unpadding
// Supports independent `hash_alg` and `mgf1_hash_alg` (e.g. SHA-1/SHA-1 for
// OPC UA Basic256Sha256 & Aes128_Sha256_RsaOaep; SHA-256/SHA-256 for Aes256_Sha256_RsaPss).
// ---------------------------------------------------------------------------
[[nodiscard]] Error rsa_encrypt_oaep_into(const RsaPublicKey& key,
                                          DigestAlgorithm hash_alg,
                                          DigestAlgorithm mgf1_hash_alg,
                                          ByteRef label,
                                          ByteRef plaintext,
                                          MutByteRef ciphertext_out) noexcept;
[[nodiscard]] Result<Array<u8>> rsa_encrypt_oaep(const RsaPublicKey& key,
                                                 DigestAlgorithm hash_alg,
                                                 DigestAlgorithm mgf1_hash_alg,
                                                 ByteRef label,
                                                 ByteRef plaintext,
                                                 Allocator* alloc = nullptr);

[[nodiscard]] Error rsa_decrypt_oaep_into(const RsaPrivateKey& key,
                                          DigestAlgorithm hash_alg,
                                          DigestAlgorithm mgf1_hash_alg,
                                          ByteRef label,
                                          ByteRef ciphertext,
                                          MutByteRef out_buf,
                                          usize& out_len) noexcept;
[[nodiscard]] Result<Array<u8>> rsa_decrypt_oaep(const RsaPrivateKey& key,
                                                 DigestAlgorithm hash_alg,
                                                 DigestAlgorithm mgf1_hash_alg,
                                                 ByteRef label,
                                                 ByteRef ciphertext,
                                                 Allocator* alloc = nullptr);

} // namespace keel::crypto
