#include "keel/crypto/blake.h"

#include "keel/crypto/ct.h"
#include "keel/memory.h"

namespace keel::crypto {

namespace {

constexpr u64 rotr64(u64 x, u32 n) noexcept { return (x >> n) | (x << (64u - n)); }
constexpr u32 rotr32(u32 x, u32 n) noexcept { return (x >> n) | (x << (32u - n)); }

constexpr u32 load_le32(const u8* p) noexcept {
    return as<u32>(p[0]) | (as<u32>(p[1]) << 8u) | (as<u32>(p[2]) << 16u) | (as<u32>(p[3]) << 24u);
}

constexpr void store_le32(u8* p, u32 v) noexcept {
    p[0] = as<u8>(v & 0xFFu);
    p[1] = as<u8>((v >> 8u) & 0xFFu);
    p[2] = as<u8>((v >> 16u) & 0xFFu);
    p[3] = as<u8>((v >> 24u) & 0xFFu);
}

constexpr u64 load_le64(const u8* p) noexcept {
    return as<u64>(p[0]) | (as<u64>(p[1]) << 8u) | (as<u64>(p[2]) << 16u) |
           (as<u64>(p[3]) << 24u) | (as<u64>(p[4]) << 32u) | (as<u64>(p[5]) << 40u) |
           (as<u64>(p[6]) << 48u) | (as<u64>(p[7]) << 56u);
}

constexpr void store_le64(u8* p, u64 v) noexcept {
    for (usize i = 0u; i < 8u; ++i) p[i] = as<u8>((v >> (i * 8u)) & 0xFFu);
}

constexpr u64 kBlake2bIv[8] = {
    0x6a09e667f3bcc908ull, 0xbb67ae8584caa73bull, 0x3c6ef372fe94f82bull, 0xa54ff53a5f1d36f1ull,
    0x510e527fade682d1ull, 0x9b05688c2b3e6c1full, 0x1f83d9abfb41bd6bull, 0x5be0cd19137e2179ull
};

constexpr u32 kBlake2sIv[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

constexpr u8 kBlake2Sigma[10][16] = {
    {0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u, 13u, 14u, 15u},
    {14u, 10u, 4u, 8u, 9u, 15u, 13u, 6u, 1u, 12u, 0u, 2u, 11u, 7u, 5u, 3u},
    {11u, 8u, 12u, 0u, 5u, 2u, 15u, 13u, 10u, 14u, 3u, 6u, 7u, 1u, 9u, 4u},
    {7u, 9u, 3u, 1u, 13u, 12u, 11u, 14u, 2u, 6u, 5u, 10u, 4u, 0u, 15u, 8u},
    {9u, 0u, 5u, 7u, 2u, 4u, 10u, 15u, 14u, 1u, 11u, 12u, 6u, 8u, 3u, 13u},
    {2u, 12u, 6u, 10u, 0u, 11u, 8u, 3u, 4u, 13u, 7u, 5u, 15u, 14u, 1u, 9u},
    {12u, 5u, 1u, 15u, 14u, 13u, 4u, 10u, 0u, 7u, 6u, 3u, 9u, 2u, 8u, 11u},
    {13u, 11u, 7u, 14u, 12u, 1u, 3u, 9u, 5u, 0u, 15u, 4u, 8u, 6u, 2u, 10u},
    {6u, 15u, 14u, 9u, 11u, 3u, 0u, 8u, 12u, 2u, 13u, 7u, 1u, 4u, 10u, 5u},
    {10u, 2u, 8u, 4u, 7u, 6u, 1u, 5u, 15u, 11u, 9u, 14u, 3u, 12u, 13u, 0u}
};

// BLAKE3 domain separation flags
constexpr u8 kB3ChunkStart        = 1u << 0u;
constexpr u8 kB3ChunkEnd          = 1u << 1u;
constexpr u8 kB3Parent            = 1u << 2u;
constexpr u8 kB3Root              = 1u << 3u;
constexpr u8 kB3KeyedHash         = 1u << 4u;
constexpr u8 kB3DeriveKeyContext  = 1u << 5u;
constexpr u8 kB3DeriveKeyMaterial = 1u << 6u;

constexpr u8 kB3MsgPerm[16] = {
    2u, 6u, 3u, 10u, 7u, 0u, 4u, 13u, 1u, 11u, 12u, 5u, 9u, 14u, 15u, 8u
};

inline void b3_g(u32 s[16], usize a, usize b, usize c, usize d, u32 mx, u32 my) noexcept {
    s[a] = s[a] + s[b] + mx;
    s[d] = rotr32(s[d] ^ s[a], 16u);
    s[c] = s[c] + s[d];
    s[b] = rotr32(s[b] ^ s[c], 12u);
    s[a] = s[a] + s[b] + my;
    s[d] = rotr32(s[d] ^ s[a], 8u);
    s[c] = s[c] + s[d];
    s[b] = rotr32(s[b] ^ s[c], 7u);
}

inline void b3_round(u32 s[16], const u32 m[16]) noexcept {
    b3_g(s, 0u, 4u, 8u,  12u, m[0],  m[1]);
    b3_g(s, 1u, 5u, 9u,  13u, m[2],  m[3]);
    b3_g(s, 2u, 6u, 10u, 14u, m[4],  m[5]);
    b3_g(s, 3u, 7u, 11u, 15u, m[6],  m[7]);
    b3_g(s, 0u, 5u, 10u, 15u, m[8],  m[9]);
    b3_g(s, 1u, 6u, 11u, 12u, m[10], m[11]);
    b3_g(s, 2u, 7u, 8u,  13u, m[12], m[13]);
    b3_g(s, 3u, 4u, 9u,  14u, m[14], m[15]);
}

void b3_compress(const u32 cv[8], const u32 block_words[16], u64 counter,
                 u32 block_len, u8 flags, u32 out[16]) noexcept {
    u32 s[16] = {
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        kBlake2sIv[0], kBlake2sIv[1], kBlake2sIv[2], kBlake2sIv[3],
        as<u32>(counter & 0xFFFFFFFFu), as<u32>(counter >> 32u), block_len, as<u32>(flags)
    };
    u32 m[16];
    for (usize i = 0u; i < 16u; ++i) m[i] = block_words[i];

    for (usize r = 0u; r < 7u; ++r) {
        b3_round(s, m);
        if (r < 6u) {
            u32 perm[16];
            for (usize i = 0u; i < 16u; ++i) perm[i] = m[kB3MsgPerm[i]];
            for (usize i = 0u; i < 16u; ++i) m[i] = perm[i];
        }
    }
    for (usize i = 0u; i < 8u; ++i) {
        out[i] = s[i] ^ s[i + 8u];
        out[i + 8u] = s[i + 8u] ^ cv[i];
    }
    detail::secure_zero_raw(s, sizeof(s));
    detail::secure_zero_raw(m, sizeof(m));
}

struct B3Output {
    u32 input_cv[8];
    u32 block_words[16];
    u64 counter;
    u32 block_len;
    u8 flags;

    void chaining_value(u32 out_cv[8]) const noexcept {
        u32 full[16];
        b3_compress(input_cv, block_words, counter, block_len, flags, full);
        for (usize i = 0u; i < 8u; ++i) out_cv[i] = full[i];
        detail::secure_zero_raw(full, sizeof(full));
    }

    void root_output_bytes(MutByteRef out, u64 seek) const noexcept {
        u64 block_idx = seek / 64u;
        usize offset_in_block = as<usize>(seek % 64u);
        usize written = 0u;
        u32 words[16];
        u8 block_bytes[64];
        while (written < out.size()) {
            b3_compress(input_cv, block_words, block_idx, block_len, as<u8>(flags | kB3Root), words);
            for (usize i = 0u; i < 16u; ++i) store_le32(block_bytes + i * 4u, words[i]);
            const usize avail = 64u - offset_in_block;
            const usize take = (out.size() - written < avail) ? (out.size() - written) : avail;
            mem_copy(out.data() + written, block_bytes + offset_in_block, take);
            written += take;
            offset_in_block = 0u;
            ++block_idx;
        }
        detail::secure_zero_raw(words, sizeof(words));
        detail::secure_zero_raw(block_bytes, sizeof(block_bytes));
    }
};

B3Output b3_parent_output(const u32 left_cv[8], const u32 right_cv[8],
                          const u32 key_words[8], u8 flags) noexcept {
    B3Output o{};
    for (usize i = 0u; i < 8u; ++i) {
        o.input_cv[i] = key_words[i];
        o.block_words[i] = left_cv[i];
        o.block_words[i + 8u] = right_cv[i];
    }
    o.counter = 0u;
    o.block_len = 64u;
    o.flags = as<u8>(flags | kB3Parent);
    return o;
}

} // namespace

// ---------------------------------------------------------------------------
// BLAKE2b
// ---------------------------------------------------------------------------
Blake2b::Blake2b() noexcept {
    KEEL_ASSERT(init(64u).is_ok());
}

Blake2b::~Blake2b() noexcept {
    detail::secure_zero_raw(m_h, sizeof(m_h));
    detail::secure_zero_raw(m_t, sizeof(m_t));
    detail::secure_zero_raw(m_buf, sizeof(m_buf));
    m_buf_len = 0u;
    m_out_len = 0u;
}

Blake2b::Blake2b(Blake2b&& other) noexcept
    : m_buf_len(other.m_buf_len), m_out_len(other.m_out_len) {
    mem_copy(m_h, other.m_h, sizeof(m_h));
    mem_copy(m_t, other.m_t, sizeof(m_t));
    mem_copy(m_buf, other.m_buf, sizeof(m_buf));
    detail::secure_zero_raw(other.m_h, sizeof(other.m_h));
    detail::secure_zero_raw(other.m_t, sizeof(other.m_t));
    detail::secure_zero_raw(other.m_buf, sizeof(other.m_buf));
    other.m_buf_len = 0u;
    other.m_out_len = 0u;
}

Blake2b& Blake2b::operator=(Blake2b&& other) noexcept {
    if (this != &other) {
        detail::secure_zero_raw(m_h, sizeof(m_h));
        detail::secure_zero_raw(m_t, sizeof(m_t));
        detail::secure_zero_raw(m_buf, sizeof(m_buf));
        mem_copy(m_h, other.m_h, sizeof(m_h));
        mem_copy(m_t, other.m_t, sizeof(m_t));
        mem_copy(m_buf, other.m_buf, sizeof(m_buf));
        m_buf_len = other.m_buf_len;
        m_out_len = other.m_out_len;
        detail::secure_zero_raw(other.m_h, sizeof(other.m_h));
        detail::secure_zero_raw(other.m_t, sizeof(other.m_t));
        detail::secure_zero_raw(other.m_buf, sizeof(other.m_buf));
        other.m_buf_len = 0u;
        other.m_out_len = 0u;
    }
    return *this;
}

Result<Blake2b> Blake2b::create(usize out_len, ByteRef key) noexcept {
    Blake2b ctx;
    KEEL_TRY(ctx.init(out_len, key));
    return ctx;
}

Blake2b Blake2b::clone() const noexcept {
    Blake2b copy;
    mem_copy(copy.m_h, m_h, sizeof(m_h));
    mem_copy(copy.m_t, m_t, sizeof(m_t));
    mem_copy(copy.m_buf, m_buf, sizeof(m_buf));
    copy.m_buf_len = m_buf_len;
    copy.m_out_len = m_out_len;
    return copy;
}

Error Blake2b::init(usize out_len, ByteRef key) noexcept {
    if (out_len == 0u || out_len > kMaxDigestSize || key.size() > kMaxKeySize) {
        detail::secure_zero_raw(m_h, sizeof(m_h));
        detail::secure_zero_raw(m_t, sizeof(m_t));
        detail::secure_zero_raw(m_buf, sizeof(m_buf));
        m_buf_len = 0u;
        m_out_len = 0u;
        return Error{ErrorCode::InvalidArgument};
    }
    for (usize i = 0u; i < 8u; ++i) m_h[i] = kBlake2bIv[i];
    m_h[0] ^= 0x01010000ull ^ (as<u64>(key.size()) << 8u) ^ as<u64>(out_len);
    m_t[0] = 0u;
    m_t[1] = 0u;
    m_buf_len = 0u;
    m_out_len = out_len;
    if (!key.empty()) {
        mem_zero(m_buf, kBlockSize);
        mem_copy(m_buf, key.data(), key.size());
        m_buf_len = kBlockSize;
    }
    return Error::ok();
}

void Blake2b::compress(const u8 block[128], bool is_last) noexcept {
    u64 v[16];
    u64 m[16];
    for (usize i = 0u; i < 8u; ++i) {
        v[i] = m_h[i];
        v[i + 8u] = kBlake2bIv[i];
    }
    v[12] ^= m_t[0];
    v[13] ^= m_t[1];
    if (is_last) v[14] = ~v[14];

    for (usize i = 0u; i < 16u; ++i) m[i] = load_le64(block + i * 8u);

    auto g = [&](usize a, usize b, usize c, usize d, u64 x, u64 y) {
        v[a] = v[a] + v[b] + x;
        v[d] = rotr64(v[d] ^ v[a], 32u);
        v[c] = v[c] + v[d];
        v[b] = rotr64(v[b] ^ v[c], 24u);
        v[a] = v[a] + v[b] + y;
        v[d] = rotr64(v[d] ^ v[a], 16u);
        v[c] = v[c] + v[d];
        v[b] = rotr64(v[b] ^ v[c], 63u);
    };

    for (usize r = 0u; r < 12u; ++r) {
        const u8* s = kBlake2Sigma[r % 10u];
        g(0u, 4u, 8u,  12u, m[s[0]],  m[s[1]]);
        g(1u, 5u, 9u,  13u, m[s[2]],  m[s[3]]);
        g(2u, 6u, 10u, 14u, m[s[4]],  m[s[5]]);
        g(3u, 7u, 11u, 15u, m[s[6]],  m[s[7]]);
        g(0u, 5u, 10u, 15u, m[s[8]],  m[s[9]]);
        g(1u, 6u, 11u, 12u, m[s[10]], m[s[11]]);
        g(2u, 7u, 8u,  13u, m[s[12]], m[s[13]]);
        g(3u, 4u, 9u,  14u, m[s[14]], m[s[15]]);
    }
    for (usize i = 0u; i < 8u; ++i) m_h[i] ^= v[i] ^ v[i + 8u];
    detail::secure_zero_raw(v, sizeof(v));
    detail::secure_zero_raw(m, sizeof(m));
}

void Blake2b::update(ByteRef data) noexcept {
    if (m_out_len == 0u || data.empty()) return;
    for (usize i = 0u; i < data.size(); ++i) {
        if (m_buf_len == kBlockSize) {
            m_t[0] += as<u64>(kBlockSize);
            if (m_t[0] < as<u64>(kBlockSize)) ++m_t[1];
            compress(m_buf, false);
            m_buf_len = 0u;
        }
        m_buf[m_buf_len++] = data[i];
    }
}

Error Blake2b::finalize_into(MutByteRef out) noexcept {
    if (m_out_len == 0u || out.size() < m_out_len) return Error{ErrorCode::InvalidArgument};
    m_t[0] += as<u64>(m_buf_len);
    if (m_t[0] < as<u64>(m_buf_len)) ++m_t[1];
    while (m_buf_len < kBlockSize) m_buf[m_buf_len++] = 0u;
    compress(m_buf, true);

    u8 full[64];
    for (usize i = 0u; i < 8u; ++i) store_le64(full + i * 8u, m_h[i]);
    mem_copy(out.data(), full, m_out_len);
    detail::secure_zero_raw(full, sizeof(full));
    KEEL_ASSERT(init(m_out_len).is_ok());
    return Error::ok();
}

Result<Array<u8>> Blake2b::finalize(Allocator* alloc) {
    if (m_out_len == 0u) return Error{ErrorCode::InvalidArgument};
    Array<u8> out(m_out_len, u8{0u}, alloc);
    KEEL_TRY(finalize_into(out.as_mut_ref()));
    return out;
}

Result<Array<u8>> Blake2b::hash(ByteRef data, usize out_len, ByteRef key, Allocator* alloc) {
    KEEL_TRY_ASSIGN(Blake2b ctx, Blake2b::create(out_len, key));
    ctx.update(data);
    return ctx.finalize(alloc);
}

// ---------------------------------------------------------------------------
// BLAKE2s
// ---------------------------------------------------------------------------
Blake2s::Blake2s() noexcept {
    KEEL_ASSERT(init(32u).is_ok());
}

Blake2s::~Blake2s() noexcept {
    detail::secure_zero_raw(m_h, sizeof(m_h));
    detail::secure_zero_raw(m_t, sizeof(m_t));
    detail::secure_zero_raw(m_buf, sizeof(m_buf));
    m_buf_len = 0u;
    m_out_len = 0u;
}

Blake2s::Blake2s(Blake2s&& other) noexcept
    : m_buf_len(other.m_buf_len), m_out_len(other.m_out_len) {
    mem_copy(m_h, other.m_h, sizeof(m_h));
    mem_copy(m_t, other.m_t, sizeof(m_t));
    mem_copy(m_buf, other.m_buf, sizeof(m_buf));
    detail::secure_zero_raw(other.m_h, sizeof(other.m_h));
    detail::secure_zero_raw(other.m_t, sizeof(other.m_t));
    detail::secure_zero_raw(other.m_buf, sizeof(other.m_buf));
    other.m_buf_len = 0u;
    other.m_out_len = 0u;
}

Blake2s& Blake2s::operator=(Blake2s&& other) noexcept {
    if (this != &other) {
        detail::secure_zero_raw(m_h, sizeof(m_h));
        detail::secure_zero_raw(m_t, sizeof(m_t));
        detail::secure_zero_raw(m_buf, sizeof(m_buf));
        mem_copy(m_h, other.m_h, sizeof(m_h));
        mem_copy(m_t, other.m_t, sizeof(m_t));
        mem_copy(m_buf, other.m_buf, sizeof(m_buf));
        m_buf_len = other.m_buf_len;
        m_out_len = other.m_out_len;
        detail::secure_zero_raw(other.m_h, sizeof(other.m_h));
        detail::secure_zero_raw(other.m_t, sizeof(other.m_t));
        detail::secure_zero_raw(other.m_buf, sizeof(other.m_buf));
        other.m_buf_len = 0u;
        other.m_out_len = 0u;
    }
    return *this;
}

Result<Blake2s> Blake2s::create(usize out_len, ByteRef key) noexcept {
    Blake2s ctx;
    KEEL_TRY(ctx.init(out_len, key));
    return ctx;
}

Blake2s Blake2s::clone() const noexcept {
    Blake2s copy;
    mem_copy(copy.m_h, m_h, sizeof(m_h));
    mem_copy(copy.m_t, m_t, sizeof(m_t));
    mem_copy(copy.m_buf, m_buf, sizeof(m_buf));
    copy.m_buf_len = m_buf_len;
    copy.m_out_len = m_out_len;
    return copy;
}

Error Blake2s::init(usize out_len, ByteRef key) noexcept {
    if (out_len == 0u || out_len > kMaxDigestSize || key.size() > kMaxKeySize) {
        detail::secure_zero_raw(m_h, sizeof(m_h));
        detail::secure_zero_raw(m_t, sizeof(m_t));
        detail::secure_zero_raw(m_buf, sizeof(m_buf));
        m_buf_len = 0u;
        m_out_len = 0u;
        return Error{ErrorCode::InvalidArgument};
    }
    for (usize i = 0u; i < 8u; ++i) m_h[i] = kBlake2sIv[i];
    m_h[0] ^= 0x01010000u ^ (as<u32>(key.size()) << 8u) ^ as<u32>(out_len);
    m_t[0] = 0u;
    m_t[1] = 0u;
    m_buf_len = 0u;
    m_out_len = out_len;
    if (!key.empty()) {
        mem_zero(m_buf, kBlockSize);
        mem_copy(m_buf, key.data(), key.size());
        m_buf_len = kBlockSize;
    }
    return Error::ok();
}

void Blake2s::compress(const u8 block[64], bool is_last) noexcept {
    u32 v[16];
    u32 m[16];
    for (usize i = 0u; i < 8u; ++i) {
        v[i] = m_h[i];
        v[i + 8u] = kBlake2sIv[i];
    }
    v[12] ^= m_t[0];
    v[13] ^= m_t[1];
    if (is_last) v[14] = ~v[14];

    for (usize i = 0u; i < 16u; ++i) m[i] = load_le32(block + i * 4u);

    auto g = [&](usize a, usize b, usize c, usize d, u32 x, u32 y) {
        v[a] = v[a] + v[b] + x;
        v[d] = rotr32(v[d] ^ v[a], 16u);
        v[c] = v[c] + v[d];
        v[b] = rotr32(v[b] ^ v[c], 12u);
        v[a] = v[a] + v[b] + y;
        v[d] = rotr32(v[d] ^ v[a], 8u);
        v[c] = v[c] + v[d];
        v[b] = rotr32(v[b] ^ v[c], 7u);
    };

    for (usize r = 0u; r < 10u; ++r) {
        const u8* s = kBlake2Sigma[r];
        g(0u, 4u, 8u,  12u, m[s[0]],  m[s[1]]);
        g(1u, 5u, 9u,  13u, m[s[2]],  m[s[3]]);
        g(2u, 6u, 10u, 14u, m[s[4]],  m[s[5]]);
        g(3u, 7u, 11u, 15u, m[s[6]],  m[s[7]]);
        g(0u, 5u, 10u, 15u, m[s[8]],  m[s[9]]);
        g(1u, 6u, 11u, 12u, m[s[10]], m[s[11]]);
        g(2u, 7u, 8u,  13u, m[s[12]], m[s[13]]);
        g(3u, 4u, 9u,  14u, m[s[14]], m[s[15]]);
    }
    for (usize i = 0u; i < 8u; ++i) m_h[i] ^= v[i] ^ v[i + 8u];
    detail::secure_zero_raw(v, sizeof(v));
    detail::secure_zero_raw(m, sizeof(m));
}

void Blake2s::update(ByteRef data) noexcept {
    if (m_out_len == 0u || data.empty()) return;
    for (usize i = 0u; i < data.size(); ++i) {
        if (m_buf_len == kBlockSize) {
            m_t[0] += as<u32>(kBlockSize);
            if (m_t[0] < as<u32>(kBlockSize)) ++m_t[1];
            compress(m_buf, false);
            m_buf_len = 0u;
        }
        m_buf[m_buf_len++] = data[i];
    }
}

Error Blake2s::finalize_into(MutByteRef out) noexcept {
    if (m_out_len == 0u || out.size() < m_out_len) return Error{ErrorCode::InvalidArgument};
    m_t[0] += as<u32>(m_buf_len);
    if (m_t[0] < as<u32>(m_buf_len)) ++m_t[1];
    while (m_buf_len < kBlockSize) m_buf[m_buf_len++] = 0u;
    compress(m_buf, true);

    u8 full[32];
    for (usize i = 0u; i < 8u; ++i) store_le32(full + i * 4u, m_h[i]);
    mem_copy(out.data(), full, m_out_len);
    detail::secure_zero_raw(full, sizeof(full));
    KEEL_ASSERT(init(m_out_len).is_ok());
    return Error::ok();
}

Result<Array<u8>> Blake2s::finalize(Allocator* alloc) {
    if (m_out_len == 0u) return Error{ErrorCode::InvalidArgument};
    Array<u8> out(m_out_len, u8{0u}, alloc);
    KEEL_TRY(finalize_into(out.as_mut_ref()));
    return out;
}

Result<Array<u8>> Blake2s::hash(ByteRef data, usize out_len, ByteRef key, Allocator* alloc) {
    KEEL_TRY_ASSIGN(Blake2s ctx, Blake2s::create(out_len, key));
    ctx.update(data);
    return ctx.finalize(alloc);
}

// ---------------------------------------------------------------------------
// BLAKE3
// ---------------------------------------------------------------------------
void Blake3::init_internal(const u32 key_words[8], u8 flags) noexcept {
    for (usize i = 0u; i < 8u; ++i) {
        m_key_words[i] = key_words[i];
        m_chunk.cv[i] = key_words[i];
    }
    m_chunk.chunk_counter = 0u;
    mem_zero(m_chunk.buf, sizeof(m_chunk.buf));
    m_chunk.buf_len = 0u;
    m_chunk.blocks_compressed = 0u;
    m_chunk.flags = flags;
    m_cv_stack_len = 0u;
    m_flags = flags;
}

void Blake3::wipe() noexcept {
    detail::secure_zero_raw(m_key_words, sizeof(m_key_words));
    detail::secure_zero_raw(&m_chunk, sizeof(m_chunk));
    detail::secure_zero_raw(m_cv_stack, sizeof(m_cv_stack));
    m_cv_stack_len = 0u;
    m_flags = 0u;
}

Blake3::Blake3() noexcept {
    init_internal(kBlake2sIv, 0u);
}

Blake3::~Blake3() noexcept {
    wipe();
}

Blake3::Blake3(Blake3&& other) noexcept
    : m_chunk(other.m_chunk),
      m_cv_stack_len(other.m_cv_stack_len),
      m_flags(other.m_flags) {
    mem_copy(m_key_words, other.m_key_words, sizeof(m_key_words));
    mem_copy(m_cv_stack, other.m_cv_stack, sizeof(m_cv_stack));
    other.wipe();
}

Blake3& Blake3::operator=(Blake3&& other) noexcept {
    if (this != &other) {
        wipe();
        mem_copy(m_key_words, other.m_key_words, sizeof(m_key_words));
        m_chunk = other.m_chunk;
        mem_copy(m_cv_stack, other.m_cv_stack, sizeof(m_cv_stack));
        m_cv_stack_len = other.m_cv_stack_len;
        m_flags = other.m_flags;
        other.wipe();
    }
    return *this;
}

Blake3 Blake3::keyed(const StaticArray<u8, kKeySize>& key) noexcept {
    u32 kw[8] = {};
    for (usize i = 0u; i < 8u; ++i) kw[i] = load_le32(key.data() + i * 4u);
    Blake3 h;
    h.init_internal(kw, kB3KeyedHash);
    detail::secure_zero_raw(kw, sizeof(kw));
    return h;
}

Blake3 Blake3::derive_key(StringRef context) noexcept {
    Blake3 ctx_hasher;
    ctx_hasher.init_internal(kBlake2sIv, kB3DeriveKeyContext);
    ctx_hasher.update(context);
    StaticArray<u8, 32u> ctx_key = ctx_hasher.finalize();
    u32 kw[8];
    for (usize i = 0u; i < 8u; ++i) kw[i] = load_le32(ctx_key.data() + i * 4u);
    Blake3 h;
    h.init_internal(kw, kB3DeriveKeyMaterial);
    secure_zero(ctx_key.as_mut_ref());
    detail::secure_zero_raw(kw, sizeof(kw));
    return h;
}

Blake3 Blake3::clone() const noexcept {
    Blake3 copy;
    mem_copy(copy.m_key_words, m_key_words, sizeof(m_key_words));
    copy.m_chunk = m_chunk;
    mem_copy(copy.m_cv_stack, m_cv_stack, sizeof(m_cv_stack));
    copy.m_cv_stack_len = m_cv_stack_len;
    copy.m_flags = m_flags;
    return copy;
}

void Blake3::reset() noexcept {
    u32 kw[8];
    for (usize i = 0u; i < 8u; ++i) kw[i] = m_key_words[i];
    init_internal(kw, m_flags);
    detail::secure_zero_raw(kw, sizeof(kw));
}

void Blake3::add_chunk_cv(u32 new_cv[8], u64 total_chunks) noexcept {
    while ((total_chunks & 1u) == 0u) {
        --m_cv_stack_len;
        const B3Output parent = b3_parent_output(m_cv_stack[m_cv_stack_len], new_cv, m_key_words, m_flags);
        parent.chaining_value(new_cv);
        total_chunks >>= 1u;
    }
    for (usize i = 0u; i < 8u; ++i) m_cv_stack[m_cv_stack_len][i] = new_cv[i];
    ++m_cv_stack_len;
}

void Blake3::update(ByteRef data) noexcept {
    if (data.empty()) return;
    usize off = 0u;
    while (off < data.size()) {
        const usize chunk_len = as<usize>(m_chunk.blocks_compressed) * 64u + as<usize>(m_chunk.buf_len);
        if (chunk_len == kChunkSize) {
            u32 words[16];
            for (usize i = 0u; i < 16u; ++i) words[i] = load_le32(m_chunk.buf + i * 4u);
            const u8 start_flag = (m_chunk.blocks_compressed == 0u) ? kB3ChunkStart : 0u;
            B3Output o{};
            for (usize i = 0u; i < 8u; ++i) o.input_cv[i] = m_chunk.cv[i];
            for (usize i = 0u; i < 16u; ++i) o.block_words[i] = words[i];
            o.counter = m_chunk.chunk_counter;
            o.block_len = as<u32>(m_chunk.buf_len);
            o.flags = as<u8>(m_chunk.flags | start_flag | kB3ChunkEnd);
            u32 chunk_cv[8];
            o.chaining_value(chunk_cv);
            const u64 total_chunks = m_chunk.chunk_counter + 1u;
            add_chunk_cv(chunk_cv, total_chunks);
            detail::secure_zero_raw(words, sizeof(words));
            detail::secure_zero_raw(&o, sizeof(o));
            detail::secure_zero_raw(chunk_cv, sizeof(chunk_cv));

            for (usize i = 0u; i < 8u; ++i) m_chunk.cv[i] = m_key_words[i];
            m_chunk.chunk_counter = total_chunks;
            mem_zero(m_chunk.buf, sizeof(m_chunk.buf));
            m_chunk.buf_len = 0u;
            m_chunk.blocks_compressed = 0u;
        }

        if (m_chunk.buf_len == 64u) {
            u32 words[16];
            for (usize i = 0u; i < 16u; ++i) words[i] = load_le32(m_chunk.buf + i * 4u);
            const u8 start_flag = (m_chunk.blocks_compressed == 0u) ? kB3ChunkStart : 0u;
            u32 out16[16];
            b3_compress(m_chunk.cv, words, m_chunk.chunk_counter, 64u,
                        as<u8>(m_chunk.flags | start_flag), out16);
            for (usize i = 0u; i < 8u; ++i) m_chunk.cv[i] = out16[i];
            detail::secure_zero_raw(words, sizeof(words));
            detail::secure_zero_raw(out16, sizeof(out16));
            ++m_chunk.blocks_compressed;
            mem_zero(m_chunk.buf, sizeof(m_chunk.buf));
            m_chunk.buf_len = 0u;
        }

        const usize want = 64u - as<usize>(m_chunk.buf_len);
        const usize take = (data.size() - off < want) ? (data.size() - off) : want;
        mem_copy(m_chunk.buf + m_chunk.buf_len, data.data() + off, take);
        m_chunk.buf_len = as<u8>(m_chunk.buf_len + take);
        off += take;
    }
}

void Blake3::finalize_into(u64 seek, MutByteRef out) const noexcept {
    if (out.empty()) return;
    u8 padded[64] = {};
    if (m_chunk.buf_len > 0u) mem_copy(padded, m_chunk.buf, m_chunk.buf_len);
    B3Output output{};
    for (usize i = 0u; i < 8u; ++i) output.input_cv[i] = m_chunk.cv[i];
    for (usize i = 0u; i < 16u; ++i) output.block_words[i] = load_le32(padded + i * 4u);
    output.counter = m_chunk.chunk_counter;
    output.block_len = as<u32>(m_chunk.buf_len);
    const u8 start_flag = (m_chunk.blocks_compressed == 0u) ? kB3ChunkStart : 0u;
    output.flags = as<u8>(m_chunk.flags | start_flag | kB3ChunkEnd);

    usize remaining = as<usize>(m_cv_stack_len);
    u32 right_cv[8] = {};
    while (remaining > 0u) {
        --remaining;
        output.chaining_value(right_cv);
        output = b3_parent_output(m_cv_stack[remaining], right_cv, m_key_words, m_flags);
    }
    output.root_output_bytes(out, seek);
    detail::secure_zero_raw(right_cv, sizeof(right_cv));
    detail::secure_zero_raw(&output, sizeof(output));
    detail::secure_zero_raw(padded, sizeof(padded));
}

void Blake3::finalize(StaticArray<u8, kDefaultDigestSize>& out) const noexcept {
    finalize_into(0u, out.as_mut_ref());
}

StaticArray<u8, Blake3::kDefaultDigestSize> Blake3::finalize() const noexcept {
    StaticArray<u8, kDefaultDigestSize> out{};
    finalize(out);
    return out;
}

Array<u8> Blake3::finalize_xof(usize out_len, u64 seek, Allocator* alloc) const {
    Array<u8> out(out_len, u8{0u}, alloc);
    finalize_into(seek, out.as_mut_ref());
    return out;
}

StaticArray<u8, Blake3::kDefaultDigestSize> Blake3::hash(ByteRef data) noexcept {
    Blake3 h;
    h.update(data);
    return h.finalize();
}

StaticArray<u8, Blake3::kDefaultDigestSize> Blake3::keyed_hash(
    const StaticArray<u8, kKeySize>& key, ByteRef data) noexcept {
    Blake3 h = Blake3::keyed(key);
    h.update(data);
    return h.finalize();
}

Array<u8> Blake3::derive(StringRef context, ByteRef key_material,
                         usize out_len, Allocator* alloc) {
    Blake3 h = Blake3::derive_key(context);
    h.update(key_material);
    return h.finalize_xof(out_len, 0u, alloc);
}

StaticArray<u8, 32u> blake2b_256(ByteRef data) noexcept {
    StaticArray<u8, 32u> out{};
    Blake2b ctx;
    KEEL_ASSERT(ctx.init(32u).is_ok());
    ctx.update(data);
    KEEL_ASSERT(ctx.finalize_into(out.as_mut_ref()).is_ok());
    return out;
}

StaticArray<u8, 64u> blake2b_512(ByteRef data) noexcept {
    StaticArray<u8, 64u> out{};
    Blake2b ctx;
    ctx.update(data);
    KEEL_ASSERT(ctx.finalize_into(out.as_mut_ref()).is_ok());
    return out;
}

StaticArray<u8, 32u> blake2s_256(ByteRef data) noexcept {
    StaticArray<u8, 32u> out{};
    Blake2s ctx;
    ctx.update(data);
    KEEL_ASSERT(ctx.finalize_into(out.as_mut_ref()).is_ok());
    return out;
}

} // namespace keel::crypto
