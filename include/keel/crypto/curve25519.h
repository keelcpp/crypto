#pragma once

#include "keel/core.h"
#include "keel/error.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/static_array.h"

namespace keel::crypto {

inline constexpr usize kX25519KeySize = 32u;
inline constexpr usize kEd25519SeedSize = 32u;
inline constexpr usize kEd25519PublicKeySize = 32u;
inline constexpr usize kEd25519SignatureSize = 64u;

// ---------------------------------------------------------------------------
// X25519 Diffie-Hellman key agreement (RFC 7748)
// Constant-time Montgomery ladder over GF(2^255 - 19).
// ---------------------------------------------------------------------------

// Computes shared secret = X25519(scalar, peer_public).
// Returns ErrorCode::VerificationFailed if the resulting shared secret is all zeros (low-order input).
[[nodiscard]] Error x25519(const StaticArray<u8, kX25519KeySize>& scalar,
                           const StaticArray<u8, kX25519KeySize>& peer_public,
                           StaticArray<u8, kX25519KeySize>& shared_out) noexcept;

[[nodiscard]] Result<StaticArray<u8, kX25519KeySize>> x25519(
    const StaticArray<u8, kX25519KeySize>& scalar,
    const StaticArray<u8, kX25519KeySize>& peer_public) noexcept;

// Derives the 32-byte X25519 public key from a 32-byte private key (basepoint u = 9).
void x25519_public_key(const StaticArray<u8, kX25519KeySize>& private_key,
                       StaticArray<u8, kX25519KeySize>& public_out) noexcept;

[[nodiscard]] StaticArray<u8, kX25519KeySize> x25519_public_key(
    const StaticArray<u8, kX25519KeySize>& private_key) noexcept;

// ---------------------------------------------------------------------------
// Ed25519 digital signatures (RFC 8032 — PureEdDSA over Edwards25519)
// Deterministic signing using SHA-512; strict canonical S < L verification.
// ---------------------------------------------------------------------------

// Derives the 32-byte Ed25519 public key from a 32-byte secret seed.
void ed25519_public_key(const StaticArray<u8, kEd25519SeedSize>& seed,
                        StaticArray<u8, kEd25519PublicKeySize>& public_out) noexcept;

[[nodiscard]] StaticArray<u8, kEd25519PublicKeySize> ed25519_public_key(
    const StaticArray<u8, kEd25519SeedSize>& seed) noexcept;

// Signs `message` deterministically with `seed` (32 bytes), writing a 64-byte signature.
void ed25519_sign(const StaticArray<u8, kEd25519SeedSize>& seed,
                  ByteRef message,
                  StaticArray<u8, kEd25519SignatureSize>& signature_out) noexcept;

[[nodiscard]] StaticArray<u8, kEd25519SignatureSize> ed25519_sign(
    const StaticArray<u8, kEd25519SeedSize>& seed, ByteRef message) noexcept;

// Verifies a 64-byte Ed25519 `signature` over `message` under `public_key`.
// Enforces canonical point encoding (y < p) and canonical scalar (S < L).
// Returns ErrorCode::VerificationFailed on invalid signature.
[[nodiscard]] Error ed25519_verify(const StaticArray<u8, kEd25519PublicKeySize>& public_key,
                                   ByteRef message,
                                   const StaticArray<u8, kEd25519SignatureSize>& signature) noexcept;

} // namespace keel::crypto
