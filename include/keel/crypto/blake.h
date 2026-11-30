#pragma once

#include "keel/array.h"
#include "keel/core.h"
#include "keel/error.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/static_array.h"

namespace keel::crypto {

// ---------------------------------------------------------------------------
// BLAKE2b (RFC 7693) — 64-bit, output 1..64 bytes, optional key 0..64 bytes
// ---------------------------------------------------------------------------
class Blake2b {
public:
    static constexpr usize kBlockSize = 128u;
    static constexpr usize kMaxDigestSize = 64u;
    static constexpr usize kMaxKeySize = 64u;

    Blake2b() noexcept;
    ~Blake2b() noexcept;

    Blake2b(const Blake2b&) = delete;
    Blake2b& operator=(const Blake2b&) = delete;
    Blake2b(Blake2b&& other) noexcept;
    Blake2b& operator=(Blake2b&& other) noexcept;

    [[nodiscard]] static Result<Blake2b> create(usize out_len = 64u, ByteRef key = {}) noexcept;
    [[nodiscard]] Blake2b clone() const noexcept;

    // Returns ErrorCode::InvalidArgument if out_len not in [1, 64] or key.size() > 64.
    [[nodiscard]] Error init(usize out_len = 64u, ByteRef key = {}) noexcept;

    void update(ByteRef data) noexcept;
    void update(StringRef data) noexcept {
        update(ByteRef(reinterpret_cast<const u8*>(data.data()), data.size()));
    }

    [[nodiscard]] Error finalize_into(MutByteRef out) noexcept;
    [[nodiscard]] Result<Array<u8>> finalize(Allocator* alloc = nullptr);

    [[nodiscard]] usize output_size() const noexcept { return m_out_len; }

    [[nodiscard]] static Result<Array<u8>> hash(ByteRef data, usize out_len = 64u,
                                                ByteRef key = {}, Allocator* alloc = nullptr);
    [[nodiscard]] static Result<Array<u8>> hash(StringRef data, usize out_len = 64u,
                                                ByteRef key = {}, Allocator* alloc = nullptr) {
        return hash(ByteRef(reinterpret_cast<const u8*>(data.data()), data.size()), out_len, key,
                    alloc);
    }

private:
    void compress(const u8 block[128], bool is_last) noexcept;

    u64 m_h[8] = {};
    u64 m_t[2] = {};
    u8 m_buf[128] = {};
    usize m_buf_len = 0u;
    usize m_out_len = 0u;
};

// ---------------------------------------------------------------------------
// BLAKE2s (RFC 7693) — 32-bit, output 1..32 bytes, optional key 0..32 bytes
// ---------------------------------------------------------------------------
class Blake2s {
public:
    static constexpr usize kBlockSize = 64u;
    static constexpr usize kMaxDigestSize = 32u;
    static constexpr usize kMaxKeySize = 32u;

    Blake2s() noexcept;
    ~Blake2s() noexcept;

    Blake2s(const Blake2s&) = delete;
    Blake2s& operator=(const Blake2s&) = delete;
    Blake2s(Blake2s&& other) noexcept;
    Blake2s& operator=(Blake2s&& other) noexcept;

    [[nodiscard]] static Result<Blake2s> create(usize out_len = 32u, ByteRef key = {}) noexcept;
    [[nodiscard]] Blake2s clone() const noexcept;

    // Returns ErrorCode::InvalidArgument if out_len not in [1, 32] or key.size() > 32.
    [[nodiscard]] Error init(usize out_len = 32u, ByteRef key = {}) noexcept;

    void update(ByteRef data) noexcept;
    void update(StringRef data) noexcept {
        update(ByteRef(reinterpret_cast<const u8*>(data.data()), data.size()));
    }

    [[nodiscard]] Error finalize_into(MutByteRef out) noexcept;
    [[nodiscard]] Result<Array<u8>> finalize(Allocator* alloc = nullptr);

    [[nodiscard]] usize output_size() const noexcept { return m_out_len; }

    [[nodiscard]] static Result<Array<u8>> hash(ByteRef data, usize out_len = 32u,
                                                ByteRef key = {}, Allocator* alloc = nullptr);
    [[nodiscard]] static Result<Array<u8>> hash(StringRef data, usize out_len = 32u,
                                                ByteRef key = {}, Allocator* alloc = nullptr) {
        return hash(ByteRef(reinterpret_cast<const u8*>(data.data()), data.size()), out_len, key,
                    alloc);
    }

private:
    void compress(const u8 block[64], bool is_last) noexcept;

    u32 m_h[8] = {};
    u32 m_t[2] = {};
    u8 m_buf[64] = {};
    usize m_buf_len = 0u;
    usize m_out_len = 0u;
};

// ---------------------------------------------------------------------------
// BLAKE3 — hash, keyed MAC (32-byte key), and key derivation (derive_key),
// with full Merkle tree streaming and arbitrary-length XOF output.
// ---------------------------------------------------------------------------
class Blake3 {
public:
    static constexpr usize kDefaultDigestSize = 32u;
    static constexpr usize kKeySize = 32u;
    static constexpr usize kBlockSize = 64u;
    static constexpr usize kChunkSize = 1024u;

    Blake3() noexcept;
    ~Blake3() noexcept;

    Blake3(const Blake3&) = delete;
    Blake3& operator=(const Blake3&) = delete;
    Blake3(Blake3&& other) noexcept;
    Blake3& operator=(Blake3&& other) noexcept;

    [[nodiscard]] static Blake3 keyed(const StaticArray<u8, kKeySize>& key) noexcept;
    [[nodiscard]] static Blake3 derive_key(StringRef context) noexcept;
    [[nodiscard]] Blake3 clone() const noexcept;

    void reset() noexcept;
    void update(ByteRef data) noexcept;
    void update(StringRef data) noexcept {
        update(ByteRef(reinterpret_cast<const u8*>(data.data()), data.size()));
    }

    // Writes `out.size()` XOF bytes starting at byte offset `seek` (or 0).
    // Does not mutate state, so finalize may be called multiple times.
    void finalize_into(u64 seek, MutByteRef out) const noexcept;
    void finalize_into(MutByteRef out) const noexcept { finalize_into(0u, out); }
    void finalize(StaticArray<u8, kDefaultDigestSize>& out) const noexcept;
    [[nodiscard]] StaticArray<u8, kDefaultDigestSize> finalize() const noexcept;
    [[nodiscard]] Array<u8> finalize_xof(usize out_len, u64 seek = 0u,
                                         Allocator* alloc = nullptr) const;

    [[nodiscard]] static StaticArray<u8, kDefaultDigestSize> hash(ByteRef data) noexcept;
    [[nodiscard]] static StaticArray<u8, kDefaultDigestSize> hash(StringRef data) noexcept {
        return hash(ByteRef(reinterpret_cast<const u8*>(data.data()), data.size()));
    }
    [[nodiscard]] static StaticArray<u8, kDefaultDigestSize> keyed_hash(
        const StaticArray<u8, kKeySize>& key, ByteRef data) noexcept;
    [[nodiscard]] static StaticArray<u8, kDefaultDigestSize> keyed_hash(
        const StaticArray<u8, kKeySize>& key, StringRef data) noexcept {
        return keyed_hash(key, ByteRef(reinterpret_cast<const u8*>(data.data()), data.size()));
    }
    [[nodiscard]] static Array<u8> derive(StringRef context, ByteRef key_material,
                                          usize out_len = 32u, Allocator* alloc = nullptr);
    [[nodiscard]] static Array<u8> derive(StringRef context, StringRef key_material,
                                          usize out_len = 32u, Allocator* alloc = nullptr) {
        return derive(
            context, ByteRef(reinterpret_cast<const u8*>(key_material.data()), key_material.size()),
            out_len, alloc);
    }

private:
    struct ChunkState {
        u32 cv[8] = {};
        u64 chunk_counter = 0u;
        u8 buf[64] = {};
        u8 buf_len = 0u;
        u8 blocks_compressed = 0u;
        u8 flags = 0u;
    };

    void init_internal(const u32 key_words[8], u8 flags) noexcept;
    void add_chunk_cv(u32 new_cv[8], u64 total_chunks) noexcept;
    void wipe() noexcept;

    u32 m_key_words[8] = {};
    ChunkState m_chunk = {};
    u32 m_cv_stack[54][8] = {};
    u8 m_cv_stack_len = 0u;
    u8 m_flags = 0u;
};

// Convenience one-shot helpers
[[nodiscard]] StaticArray<u8, 32u> blake2b_256(ByteRef data) noexcept;
[[nodiscard]] StaticArray<u8, 64u> blake2b_512(ByteRef data) noexcept;
[[nodiscard]] StaticArray<u8, 32u> blake2s_256(ByteRef data) noexcept;
[[nodiscard]] inline StaticArray<u8, 32u> blake2b_256(StringRef data) noexcept {
    return blake2b_256(ByteRef(reinterpret_cast<const u8*>(data.data()), data.size()));
}
[[nodiscard]] inline StaticArray<u8, 64u> blake2b_512(StringRef data) noexcept {
    return blake2b_512(ByteRef(reinterpret_cast<const u8*>(data.data()), data.size()));
}
[[nodiscard]] inline StaticArray<u8, 32u> blake2s_256(StringRef data) noexcept {
    return blake2s_256(ByteRef(reinterpret_cast<const u8*>(data.data()), data.size()));
}
[[nodiscard]] inline StaticArray<u8, 32u> blake3(ByteRef data) noexcept { return Blake3::hash(data); }
[[nodiscard]] inline StaticArray<u8, 32u> blake3(StringRef data) noexcept { return Blake3::hash(data); }

} // namespace keel::crypto
