#pragma once

#include "keel/array.h"
#include "keel/core.h"
#include "keel/error.h"
#include "keel/ref.h"
#include "keel/result.h"

namespace keel::crypto {

enum class Argon2Type : u32 {
    Argon2d = 0u,
    Argon2i = 1u,
    Argon2id = 2u,
};

struct Argon2Params {
    Argon2Type type = Argon2Type::Argon2id;
    u32 memory_kib = 65536u;   // Memory cost in KiB (>= 8 * parallelism)
    u32 iterations = 3u;       // Time cost / passes (>= 1)
    u32 parallelism = 1u;      // Lanes (>= 1)
    u32 tag_len = 32u;         // Output tag length in bytes (>= 4)
};

// RFC 9106 Argon2 (v1.3 — Argon2id / Argon2i / Argon2d).
// Returns ErrorCode::InvalidArgument on invalid parameters.
[[nodiscard]] Result<Array<u8>> argon2(ByteRef password,
                                       ByteRef salt,
                                       const Argon2Params& params = {},
                                       Allocator* alloc = nullptr);

// Full RFC 9106 Argon2 overload with optional secret key `secret` and `associated_data`.
[[nodiscard]] Result<Array<u8>> argon2(ByteRef password,
                                       ByteRef salt,
                                       ByteRef secret,
                                       ByteRef associated_data,
                                       const Argon2Params& params = {},
                                       Allocator* alloc = nullptr);

[[nodiscard]] inline Result<Array<u8>> argon2id(ByteRef password,
                                                ByteRef salt,
                                                u32 memory_kib = 65536u,
                                                u32 iterations = 3u,
                                                u32 parallelism = 1u,
                                                u32 tag_len = 32u,
                                                Allocator* alloc = nullptr) {
    const Argon2Params p{
        .type = Argon2Type::Argon2id,
        .memory_kib = memory_kib,
        .iterations = iterations,
        .parallelism = parallelism,
        .tag_len = tag_len,
    };
    return argon2(password, salt, {}, {}, p, alloc);
}

} // namespace keel::crypto
