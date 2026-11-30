#pragma once

#include "keel/array.h"
#include "keel/core.h"
#include "keel/crypto/digest.h"
#include "keel/error.h"
#include "keel/ref.h"

namespace keel::crypto {

// Streaming HMAC (RFC 2104 / RFC 4231) over any DigestAlgorithm.
class Hmac {
public:
    Hmac(DigestAlgorithm alg, ByteRef key) noexcept;
    Hmac(DigestAlgorithm alg, StringRef key) noexcept
        : Hmac(alg, ByteRef(reinterpret_cast<const u8*>(key.data()), key.size())) {}
    ~Hmac() noexcept;

    Hmac(const Hmac&) = delete;
    Hmac& operator=(const Hmac&) = delete;
    Hmac(Hmac&& other) noexcept;
    Hmac& operator=(Hmac&& other) noexcept;

    [[nodiscard]] DigestAlgorithm algorithm() const noexcept { return m_alg; }
    [[nodiscard]] usize output_size() const noexcept { return digest_output_size(m_alg); }
    [[nodiscard]] Hmac clone() const noexcept;

    // Reset streaming state while retaining the prepared key.
    void reset() noexcept;

    void update(ByteRef data) noexcept;
    void update(StringRef data) noexcept {
        update(ByteRef(reinterpret_cast<const u8*>(data.data()), data.size()));
    }

    // Finalize MAC into `out` (must have size >= output_size()) and reset for next message.
    [[nodiscard]] Error finalize_into(MutByteRef out) noexcept;
    [[nodiscard]] Array<u8> finalize(Allocator* alloc = nullptr);

    [[nodiscard]] static Array<u8> compute(
        DigestAlgorithm alg, ByteRef key, ByteRef data, Allocator* alloc = nullptr);
    [[nodiscard]] static Array<u8> compute(
        DigestAlgorithm alg, ByteRef key, StringRef data, Allocator* alloc = nullptr) {
        return compute(alg, key, ByteRef(reinterpret_cast<const u8*>(data.data()), data.size()),
                       alloc);
    }

    // Constant-time MAC verification. Returns ErrorCode::VerificationFailed on mismatch.
    [[nodiscard]] static Error verify(
        DigestAlgorithm alg, ByteRef key, ByteRef data, ByteRef expected_tag) noexcept;
    [[nodiscard]] static Error verify(
        DigestAlgorithm alg, ByteRef key, StringRef data, ByteRef expected_tag) noexcept {
        return verify(alg, key, ByteRef(reinterpret_cast<const u8*>(data.data()), data.size()),
                      expected_tag);
    }

private:
    DigestAlgorithm m_alg;
    u8 m_ipad[kMaxDigestBlockSize];
    u8 m_opad[kMaxDigestBlockSize];
    usize m_block_size;
    Digest m_inner;
};

} // namespace keel::crypto
