#pragma once

#include "keel/array.h"
#include "keel/core.h"
#include "keel/error.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/static_array.h"

namespace keel::crypto {

// ---------------------------------------------------------------------------
// Misuse-resistant high-level authenticated encryption APIs:
//
// 1. SecretBox (symmetric, 32-byte key):
//    Wire format: [24-byte random nonce || ciphertext || 16-byte Poly1305 tag]
//    Cipher: XChaCha20-Poly1305 (safe for random nonces).
//
// 2. SealedBox (anonymous public-key encryption to recipient X25519 pubkey):
//    Wire format: [32-byte ephemeral X25519 pubkey || ciphertext || 16-byte tag]
//    Key schedule: HKDF-SHA256(salt = ephem_pub || recipient_pub,
//                              ikm  = X25519(ephem_priv, recipient_pub),
//                              info = "keel-sealed-box-v1") -> (32B key || 24B nonce)
//    Cipher: XChaCha20-Poly1305.
// ---------------------------------------------------------------------------

inline constexpr usize kSecretBoxKeySize = 32u;
inline constexpr usize kSecretBoxOverhead = 24u + 16u;
inline constexpr usize kSealedBoxOverhead = 32u + 16u;

[[nodiscard]] Result<Array<u8>> secret_box_seal(const StaticArray<u8, kSecretBoxKeySize>& key,
                                                ByteRef plaintext,
                                                ByteRef aad = {},
                                                Allocator* alloc = nullptr);

[[nodiscard]] Result<Array<u8>> secret_box_open(const StaticArray<u8, kSecretBoxKeySize>& key,
                                                ByteRef sealed,
                                                ByteRef aad = {},
                                                Allocator* alloc = nullptr);

[[nodiscard]] Result<Array<u8>> sealed_box_seal(const StaticArray<u8, 32u>& recipient_public,
                                                ByteRef plaintext,
                                                ByteRef aad = {},
                                                Allocator* alloc = nullptr);

[[nodiscard]] Result<Array<u8>> sealed_box_open(const StaticArray<u8, 32u>& recipient_secret,
                                                const StaticArray<u8, 32u>& recipient_public,
                                                ByteRef sealed,
                                                ByteRef aad = {},
                                                Allocator* alloc = nullptr);

} // namespace keel::crypto
