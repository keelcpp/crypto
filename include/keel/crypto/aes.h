#pragma once

#include "keel/array.h"
#include "keel/core.h"
#include "keel/error.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/static_array.h"

namespace keel::crypto {

inline constexpr usize kAesBlockSize = 16u;
inline constexpr usize kAes128KeySize = 16u;
inline constexpr usize kAes192KeySize = 24u;
inline constexpr usize kAes256KeySize = 32u;
inline constexpr usize kAesGcmTagSize = 16u;
inline constexpr usize kAesGcmDefaultNonceSize = 12u;

// ---------------------------------------------------------------------------
// Constant-time AES block cipher (FIPS-197: AES-128 / AES-192 / AES-256).
// Uses an algebraic GF(2^8) S-box (zero lookup tables -> cache-timing safe).
// Round keys are securely wiped on destruction and move.
// ---------------------------------------------------------------------------
class Aes {
public:
    Aes() noexcept = default;
    ~Aes() noexcept;

    Aes(const Aes&) = delete;
    Aes& operator=(const Aes&) = delete;
    Aes(Aes&& other) noexcept;
    Aes& operator=(Aes&& other) noexcept;

    [[nodiscard]] static Result<Aes> create(ByteRef key) noexcept;

    // Initialize key schedule for a 16-, 24-, or 32-byte key.
    // Returns ErrorCode::InvalidArgument if key.size() is not 16, 24, or 32.
    [[nodiscard]] Error init(ByteRef key) noexcept;

    [[nodiscard]] bool valid() const noexcept { return m_rounds != 0u; }
    [[nodiscard]] usize rounds() const noexcept { return m_rounds; }

    // Encrypt / decrypt a single 16-byte block (in and out may alias).
    void encrypt_block(const StaticArray<u8, kAesBlockSize>& in,
                       StaticArray<u8, kAesBlockSize>& out) const noexcept;
    [[nodiscard]] StaticArray<u8, kAesBlockSize> encrypt_block(
        const StaticArray<u8, kAesBlockSize>& in) const noexcept;

    void decrypt_block(const StaticArray<u8, kAesBlockSize>& in,
                       StaticArray<u8, kAesBlockSize>& out) const noexcept;
    [[nodiscard]] StaticArray<u8, kAesBlockSize> decrypt_block(
        const StaticArray<u8, kAesBlockSize>& in) const noexcept;

private:
    void encrypt_block_raw(const u8 in[16], u8 out[16]) const noexcept;
    void decrypt_block_raw(const u8 in[16], u8 out[16]) const noexcept;

    friend Error aes_ctr_xor(ByteRef key, const StaticArray<u8, kAesBlockSize>& iv,
                             ByteRef in, MutByteRef out) noexcept;
    friend Error aes_cbc_encrypt_blocks(ByteRef key, const StaticArray<u8, kAesBlockSize>& iv,
                                        ByteRef in, MutByteRef out) noexcept;
    friend Error aes_cbc_decrypt_blocks(ByteRef key, const StaticArray<u8, kAesBlockSize>& iv,
                                        ByteRef in, MutByteRef out) noexcept;
    friend Result<Array<u8>> aes_cbc_encrypt(ByteRef key, const StaticArray<u8, kAesBlockSize>& iv,
                                             ByteRef plaintext, Allocator* alloc);
    friend Error aes_gcm_encrypt(ByteRef key, ByteRef nonce, ByteRef aad,
                                 ByteRef plaintext, MutByteRef ciphertext,
                                 StaticArray<u8, kAesGcmTagSize>& tag_out) noexcept;
    friend Error aes_gcm_decrypt(ByteRef key, ByteRef nonce, ByteRef aad,
                                 ByteRef ciphertext, const StaticArray<u8, kAesGcmTagSize>& tag,
                                 MutByteRef plaintext) noexcept;

    u32 m_rk[60] = {};
    usize m_rounds = 0u;
};

// ---------------------------------------------------------------------------
// AES-CTR (NIST SP 800-38A): 128-bit big-endian counter increment.
// `in` and `out` may alias; returns ErrorCode::InvalidArgument on invalid key size or mismatched lengths.
// ---------------------------------------------------------------------------
[[nodiscard]] Error aes_ctr_xor(ByteRef key, const StaticArray<u8, kAesBlockSize>& iv,
                                ByteRef in, MutByteRef out) noexcept;

// ---------------------------------------------------------------------------
// AES-CBC (NIST SP 800-38A):
// - Raw block form: length must be a multiple of 16 bytes (no padding).
// - PKCS#7 form: adds/validates PKCS#7 padding in constant time.
// ---------------------------------------------------------------------------
[[nodiscard]] Error aes_cbc_encrypt_blocks(ByteRef key, const StaticArray<u8, kAesBlockSize>& iv,
                                           ByteRef in, MutByteRef out) noexcept;
[[nodiscard]] Error aes_cbc_decrypt_blocks(ByteRef key, const StaticArray<u8, kAesBlockSize>& iv,
                                           ByteRef in, MutByteRef out) noexcept;

[[nodiscard]] Result<Array<u8>> aes_cbc_encrypt(ByteRef key, const StaticArray<u8, kAesBlockSize>& iv,
                                                ByteRef plaintext,
                                                Allocator* alloc = nullptr);
[[nodiscard]] Result<Array<u8>> aes_cbc_decrypt(ByteRef key, const StaticArray<u8, kAesBlockSize>& iv,
                                                ByteRef ciphertext,
                                                Allocator* alloc = nullptr);

// ---------------------------------------------------------------------------
// AES-GCM AEAD (NIST SP 800-38D: AES-128-GCM / AES-192-GCM / AES-256-GCM).
// Supports arbitrary non-empty nonce lengths (12-byte fast path per spec).
// ---------------------------------------------------------------------------
[[nodiscard]] Error aes_gcm_encrypt(ByteRef key, ByteRef nonce, ByteRef aad,
                                    ByteRef plaintext, MutByteRef ciphertext,
                                    StaticArray<u8, kAesGcmTagSize>& tag_out) noexcept;

// Decrypts and verifies the 16-byte authentication tag in constant time.
// On authentication failure, `plaintext` is wiped with secure_zero and ErrorCode::VerificationFailed is returned.
[[nodiscard]] Error aes_gcm_decrypt(ByteRef key, ByteRef nonce, ByteRef aad,
                                    ByteRef ciphertext, const StaticArray<u8, kAesGcmTagSize>& tag,
                                    MutByteRef plaintext) noexcept;

} // namespace keel::crypto
