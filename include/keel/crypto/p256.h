#pragma once

#include "keel/core.h"
#include "keel/error.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/static_array.h"

namespace keel::crypto {

inline constexpr usize kP256ScalarSize = 32u;
inline constexpr usize kP256PublicKeySize = 65u; // Uncompressed SEC1: 0x04 || X_be32 || Y_be32
inline constexpr usize kP256SignatureSize = 64u; // Raw IEEE P1363: R_be32 || S_be32

// Move-only NIST P-256 (secp256r1) keypair; securely wipes `secret_key` on destruction and move.
struct P256KeyPair {
    StaticArray<u8, kP256ScalarSize> secret_key{};
    StaticArray<u8, kP256PublicKeySize> public_key{};

    P256KeyPair() noexcept = default;
    ~P256KeyPair() noexcept;

    P256KeyPair(const P256KeyPair&) = delete;
    P256KeyPair& operator=(const P256KeyPair&) = delete;
    P256KeyPair(P256KeyPair&& other) noexcept;
    P256KeyPair& operator=(P256KeyPair&& other) noexcept;
};

// Generates a fresh P-256 keypair using keel::os_random_bytes.
[[nodiscard]] Result<P256KeyPair> generate_p256_keypair() noexcept;

// Derives the 65-byte uncompressed public key from a 32-byte big-endian private scalar d (1 <= d < n).
[[nodiscard]] Error p256_public_key(const StaticArray<u8, kP256ScalarSize>& secret_key,
                                    StaticArray<u8, kP256PublicKeySize>& public_out) noexcept;

// ECDH shared secret X-coordinate (32 bytes big-endian) on secp256r1.
// Validates peer point encoding (0x04 || X || Y), X < p, Y < p, and curve membership Y^2 == X^3 - 3X + b (mod p).
[[nodiscard]] Error p256_ecdh(const StaticArray<u8, kP256ScalarSize>& secret_key,
                              ByteRef peer_public,
                              StaticArray<u8, kP256ScalarSize>& shared_x_out) noexcept;

// Deterministic RFC 6979 ECDSA signing (HMAC-SHA256 nonce k, low-S normalized S <= n/2).
// `digest` is the pre-hashed message digest (e.g. 32-byte SHA-256).
[[nodiscard]] Error p256_ecdsa_sign(const StaticArray<u8, kP256ScalarSize>& secret_key,
                                    ByteRef digest,
                                    StaticArray<u8, kP256SignatureSize>& signature_out) noexcept;

// ECDSA verification over secp256r1. Validates public key on-curve and 1 <= r, s < n.
[[nodiscard]] Error p256_ecdsa_verify(ByteRef public_key,
                                      ByteRef digest,
                                      const StaticArray<u8, kP256SignatureSize>& signature) noexcept;

} // namespace keel::crypto
