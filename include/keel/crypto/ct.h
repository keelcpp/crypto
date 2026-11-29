#pragma once

#include "keel/array.h"
#include "keel/core.h"
#include "keel/error.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/string.h"

namespace keel::crypto {

namespace detail {
void secure_zero_raw(void* ptr, usize len) noexcept;
} // namespace detail

// Overwrite sensitive memory so the compiler cannot optimize the wipe away.
inline void secure_zero(MutByteRef buf) noexcept {
    detail::secure_zero_raw(buf.data(), buf.size());
}

template <typename T>
    requires IsTriviallyCopyable<T>
inline void secure_zero_slice(MutArrayRef<T> buf) noexcept {
    detail::secure_zero_raw(buf.data(), buf.size() * sizeof(T));
}

// Constant-time equality over two byte slices.
// Returns false immediately only if sizes differ; compares all bytes otherwise.
[[nodiscard]] bool ct_equal(ByteRef a, ByteRef b) noexcept;

// Constant-time select: mask == 0xFF returns a; mask == 0x00 returns b.
[[nodiscard]] constexpr u8 ct_select_u8(u8 mask, u8 a, u8 b) noexcept {
    return as<u8>((a & mask) | (b & as<u8>(~mask)));
}

// Constant-time select: mask == 0xFFFFFFFFu returns a; mask == 0u returns b.
[[nodiscard]] constexpr u32 ct_select_u32(u32 mask, u32 a, u32 b) noexcept {
    return (a & mask) | (b & ~mask);
}

// Encode bytes to lowercase (default) or uppercase hexadecimal string.
[[nodiscard]] String to_hex(ByteRef bytes, bool uppercase = false, Allocator* alloc = nullptr);

// Decode hexadecimal string to bytes. Returns ErrorCode::InvalidData on odd length or invalid hex characters.
[[nodiscard]] Result<Array<u8>> from_hex(StringRef hex, Allocator* alloc = nullptr);

} // namespace keel::crypto
