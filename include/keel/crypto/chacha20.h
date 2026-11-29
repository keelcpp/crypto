#pragma once

#include "keel/core.h"
#include "keel/error.h"
#include "keel/ref.h"
#include "keel/static_array.h"

namespace keel::crypto {

inline constexpr usize kChaCha20KeySize = 32u;
inline constexpr usize kChaCha20NonceSize = 12u;
inline constexpr usize kXChaCha20NonceSize = 24u;
inline constexpr usize kHChaCha20NonceSize = 16u;
inline constexpr usize kChaCha20BlockSize = 64u;
inline constexpr usize kPoly1305KeySize = 32u;
inline constexpr usize kPoly1305TagSize = 16u;

// ---------------------------------------------------------------------------
// ChaCha20 (RFC 8439) & HChaCha20 (draft-irtf-cfrg-xchacha)
// ---------------------------------------------------------------------------
void chacha20_block(const StaticArray<u8, kChaCha20KeySize>& key, u32 counter,
                    const StaticArray<u8, kChaCha20NonceSize>& nonce,
                    StaticArray<u8, kChaCha20BlockSize>& out) noexcept;

[[nodiscard]] StaticArray<u8, kChaCha20BlockSize> chacha20_block(
    const StaticArray<u8, kChaCha20KeySize>& key, u32 counter,
    const StaticArray<u8, kChaCha20NonceSize>& nonce) noexcept;

// XORs `in` with ChaCha20 keystream starting at `counter` into `out` (in and out may alias).
// Returns ErrorCode::InvalidArgument if in.size() != out.size().
[[nodiscard]] Error chacha20_xor(const StaticArray<u8, kChaCha20KeySize>& key, u32 counter,
                                 const StaticArray<u8, kChaCha20NonceSize>& nonce,
                                 ByteRef in, MutByteRef out) noexcept;

// HChaCha20 subkey derivation (32-byte key + 16-byte nonce -> 32-byte subkey).
void hchacha20(const StaticArray<u8, kChaCha20KeySize>& key,
               const StaticArray<u8, kHChaCha20NonceSize>& nonce,
               StaticArray<u8, kChaCha20KeySize>& out) noexcept;

[[nodiscard]] StaticArray<u8, kChaCha20KeySize> hchacha20(
    const StaticArray<u8, kChaCha20KeySize>& key,
    const StaticArray<u8, kHChaCha20NonceSize>& nonce) noexcept;

// ---------------------------------------------------------------------------
// Poly1305 one-time authenticator (RFC 8439) — 26-bit limb constant-time impl
// ---------------------------------------------------------------------------
class Poly1305 {
public:
    static constexpr usize kKeySize = 32u;
    static constexpr usize kTagSize = 16u;

    Poly1305() noexcept = default;
    explicit Poly1305(const StaticArray<u8, kKeySize>& key) noexcept { init(key); }
    ~Poly1305() noexcept;

    Poly1305(const Poly1305&) = delete;
    Poly1305& operator=(const Poly1305&) = delete;
    Poly1305(Poly1305&& other) noexcept;
    Poly1305& operator=(Poly1305&& other) noexcept;

    void init(const StaticArray<u8, kKeySize>& key) noexcept;
    void update(ByteRef data) noexcept;
    void finalize(StaticArray<u8, kTagSize>& tag_out) noexcept;
    [[nodiscard]] StaticArray<u8, kTagSize> finalize() noexcept;

    [[nodiscard]] static StaticArray<u8, kTagSize> mac(
        const StaticArray<u8, kKeySize>& key, ByteRef msg) noexcept;

    [[nodiscard]] static Error verify(
        const StaticArray<u8, kKeySize>& key, ByteRef msg,
        const StaticArray<u8, kTagSize>& expected_tag) noexcept;

private:
    void process_block(const u8 block[16], bool is_final, usize len) noexcept;
    void wipe() noexcept;

    u32 m_r[5] = {};
    u32 m_h[5] = {};
    u32 m_pad[4] = {};
    u8 m_buf[16] = {};
    usize m_buf_len = 0u;
};

// ---------------------------------------------------------------------------
// ChaCha20-Poly1305 AEAD (RFC 8439 §2.8)
// ---------------------------------------------------------------------------
[[nodiscard]] Error chacha20_poly1305_encrypt(
    const StaticArray<u8, kChaCha20KeySize>& key,
    const StaticArray<u8, kChaCha20NonceSize>& nonce,
    ByteRef aad, ByteRef plaintext,
    MutByteRef ciphertext,
    StaticArray<u8, kPoly1305TagSize>& tag_out) noexcept;

// Decrypts and verifies the 16-byte tag in constant time.
// Wipes `plaintext` with secure_zero and returns ErrorCode::VerificationFailed on authentication failure.
[[nodiscard]] Error chacha20_poly1305_decrypt(
    const StaticArray<u8, kChaCha20KeySize>& key,
    const StaticArray<u8, kChaCha20NonceSize>& nonce,
    ByteRef aad, ByteRef ciphertext,
    const StaticArray<u8, kPoly1305TagSize>& tag,
    MutByteRef plaintext) noexcept;

// ---------------------------------------------------------------------------
// XChaCha20-Poly1305 AEAD (24-byte extended nonce via HChaCha20)
// ---------------------------------------------------------------------------
[[nodiscard]] Error xchacha20_poly1305_encrypt(
    const StaticArray<u8, kChaCha20KeySize>& key,
    const StaticArray<u8, kXChaCha20NonceSize>& nonce,
    ByteRef aad, ByteRef plaintext,
    MutByteRef ciphertext,
    StaticArray<u8, kPoly1305TagSize>& tag_out) noexcept;

[[nodiscard]] Error xchacha20_poly1305_decrypt(
    const StaticArray<u8, kChaCha20KeySize>& key,
    const StaticArray<u8, kXChaCha20NonceSize>& nonce,
    ByteRef aad, ByteRef ciphertext,
    const StaticArray<u8, kPoly1305TagSize>& tag,
    MutByteRef plaintext) noexcept;

} // namespace keel::crypto
