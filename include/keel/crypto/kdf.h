#pragma once

#include "keel/array.h"
#include "keel/core.h"
#include "keel/crypto/digest.h"
#include "keel/error.h"
#include "keel/ref.h"
#include "keel/result.h"

namespace keel::crypto {

// HKDF-Extract (RFC 5869 Section 2.2): PRK = HMAC-Hash(salt, IKM).
// If salt is empty, a zero-filled buffer of HashLen bytes is used.
[[nodiscard]] Array<u8> hkdf_extract(
    DigestAlgorithm alg, ByteRef salt, ByteRef ikm, Allocator* alloc = nullptr);

// HKDF-Expand (RFC 5869 Section 2.3): derives `out_len` bytes from PRK and info.
// Returns ErrorCode::InvalidArgument if out_len > 255 * HashLen or prk.size() < HashLen.
[[nodiscard]] Result<Array<u8>> hkdf_expand(
    DigestAlgorithm alg,
    ByteRef prk,
    ByteRef info,
    usize out_len,
    Allocator* alloc = nullptr);

// Full HKDF (Extract + Expand, RFC 5869).
// Returns ErrorCode::InvalidArgument if out_len > 255 * HashLen.
[[nodiscard]] Result<Array<u8>> hkdf(
    DigestAlgorithm alg,
    ByteRef salt,
    ByteRef ikm,
    ByteRef info,
    usize out_len,
    Allocator* alloc = nullptr);

// PBKDF2-HMAC (RFC 2898 / RFC 6070).
// Returns ErrorCode::InvalidArgument if iterations == 0.
[[nodiscard]] Result<Array<u8>> pbkdf2_hmac(
    DigestAlgorithm alg,
    ByteRef password,
    ByteRef salt,
    u32 iterations,
    usize out_len,
    Allocator* alloc = nullptr);

} // namespace keel::crypto
