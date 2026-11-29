#include "keel/crypto/chacha20.h"

#include "keel/crypto/ct.h"
#include "keel/memory.h"

namespace keel::crypto {

namespace {

[[nodiscard]] constexpr u32 load_le32(const u8* p) noexcept {
    return as<u32>(p[0]) | (as<u32>(p[1]) << 8u) | (as<u32>(p[2]) << 16u) | (as<u32>(p[3]) << 24u);
}

constexpr void store_le32(u8* p, u32 v) noexcept {
    p[0] = as<u8>(v & 0xFFu);
    p[1] = as<u8>((v >> 8u) & 0xFFu);
    p[2] = as<u8>((v >> 16u) & 0xFFu);
    p[3] = as<u8>((v >> 24u) & 0xFFu);
}

constexpr void store_le64(u8* p, u64 v) noexcept {
    for (usize i = 0u; i < 8u; ++i) p[i] = as<u8>((v >> (8u * i)) & 0xFFu);
}

[[nodiscard]] constexpr u32 rotl32(u32 v, u32 n) noexcept {
    return (v << n) | (v >> (32u - n));
}

constexpr void quarter_round(u32& a, u32& b, u32& c, u32& d) noexcept {
    a += b;
    d ^= a;
    d = rotl32(d, 16u);
    c += d;
    b ^= c;
    b = rotl32(b, 12u);
    a += b;
    d ^= a;
    d = rotl32(d, 8u);
    c += d;
    b ^= c;
    b = rotl32(b, 7u);
}

void chacha20_core(u32 state[16]) noexcept {
    for (u32 i = 0u; i < 10u; ++i) {
        quarter_round(state[0], state[4], state[8], state[12]);
        quarter_round(state[1], state[5], state[9], state[13]);
        quarter_round(state[2], state[6], state[10], state[14]);
        quarter_round(state[3], state[7], state[11], state[15]);
        quarter_round(state[0], state[5], state[10], state[15]);
        quarter_round(state[1], state[6], state[11], state[12]);
        quarter_round(state[2], state[7], state[8], state[13]);
        quarter_round(state[3], state[4], state[9], state[14]);
    }
}

void poly1305_pad16(Poly1305& poly, usize len) noexcept {
    const usize rem = len % 16u;
    if (rem != 0u) {
        static constexpr u8 kZeros[16] = {};
        poly.update(ByteRef(kZeros, 16u - rem));
    }
}

void compute_aead_tag(const StaticArray<u8, kChaCha20KeySize>& key,
                      const StaticArray<u8, kChaCha20NonceSize>& nonce,
                      ByteRef aad, ByteRef ciphertext,
                      StaticArray<u8, kPoly1305TagSize>& tag_out) noexcept {
    StaticArray<u8, 64u> otk_block = chacha20_block(key, 0u, nonce);
    StaticArray<u8, 32u> otk{};
    mem_copy(otk.data(), otk_block.data(), 32u);

    Poly1305 poly(otk);
    poly.update(aad);
    poly1305_pad16(poly, aad.size());
    poly.update(ciphertext);
    poly1305_pad16(poly, ciphertext.size());

    u8 lens[16];
    store_le64(lens, as<u64>(aad.size()));
    store_le64(lens + 8u, as<u64>(ciphertext.size()));
    poly.update(ByteRef(lens, 16u));
    poly.finalize(tag_out);

    secure_zero(otk_block.as_mut_ref());
    secure_zero(otk.as_mut_ref());
}

} // namespace

void chacha20_block(const StaticArray<u8, kChaCha20KeySize>& key, u32 counter,
                    const StaticArray<u8, kChaCha20NonceSize>& nonce,
                    StaticArray<u8, kChaCha20BlockSize>& out) noexcept {
    const u8* k = key.data();
    const u8* n = nonce.data();
    u32 init[16] = {
        0x61707865u, 0x3320646Eu, 0x79622D32u, 0x6B206574u,
        load_le32(k + 0u),  load_le32(k + 4u),  load_le32(k + 8u),  load_le32(k + 12u),
        load_le32(k + 16u), load_le32(k + 20u), load_le32(k + 24u), load_le32(k + 28u),
        counter,
        load_le32(n + 0u), load_le32(n + 4u), load_le32(n + 8u),
    };
    u32 work[16];
    mem_copy(work, init, sizeof(init));
    chacha20_core(work);
    for (usize i = 0u; i < 16u; ++i) store_le32(out.data() + 4u * i, work[i] + init[i]);
    detail::secure_zero_raw(init, sizeof(init));
    detail::secure_zero_raw(work, sizeof(work));
}

StaticArray<u8, kChaCha20BlockSize> chacha20_block(
    const StaticArray<u8, kChaCha20KeySize>& key, u32 counter,
    const StaticArray<u8, kChaCha20NonceSize>& nonce) noexcept {
    StaticArray<u8, kChaCha20BlockSize> out{};
    chacha20_block(key, counter, nonce, out);
    return out;
}

Error chacha20_xor(const StaticArray<u8, kChaCha20KeySize>& key, u32 counter,
                   const StaticArray<u8, kChaCha20NonceSize>& nonce,
                   ByteRef in, MutByteRef out) noexcept {
    if (in.size() != out.size()) return Error{ErrorCode::InvalidArgument};
    StaticArray<u8, 64u> ks{};
    usize off = 0u;
    u32 ctr = counter;
    while (off < in.size()) {
        chacha20_block(key, ctr, nonce, ks);
        ++ctr;
        const usize n = (in.size() - off < 64u) ? (in.size() - off) : 64u;
        for (usize i = 0u; i < n; ++i) out[off + i] = as<u8>(in[off + i] ^ ks[i]);
        off += n;
    }
    secure_zero(ks.as_mut_ref());
    return Error::ok();
}

void hchacha20(const StaticArray<u8, kChaCha20KeySize>& key,
               const StaticArray<u8, kHChaCha20NonceSize>& nonce,
               StaticArray<u8, kChaCha20KeySize>& out) noexcept {
    const u8* k = key.data();
    const u8* n = nonce.data();
    u32 state[16] = {
        0x61707865u, 0x3320646Eu, 0x79622D32u, 0x6B206574u,
        load_le32(k + 0u),  load_le32(k + 4u),  load_le32(k + 8u),  load_le32(k + 12u),
        load_le32(k + 16u), load_le32(k + 20u), load_le32(k + 24u), load_le32(k + 28u),
        load_le32(n + 0u),  load_le32(n + 4u),  load_le32(n + 8u),  load_le32(n + 12u),
    };
    chacha20_core(state);
    u8* o = out.data();
    store_le32(o + 0u, state[0]);
    store_le32(o + 4u, state[1]);
    store_le32(o + 8u, state[2]);
    store_le32(o + 12u, state[3]);
    store_le32(o + 16u, state[12]);
    store_le32(o + 20u, state[13]);
    store_le32(o + 24u, state[14]);
    store_le32(o + 28u, state[15]);
    detail::secure_zero_raw(state, sizeof(state));
}

StaticArray<u8, kChaCha20KeySize> hchacha20(
    const StaticArray<u8, kChaCha20KeySize>& key,
    const StaticArray<u8, kHChaCha20NonceSize>& nonce) noexcept {
    StaticArray<u8, kChaCha20KeySize> out{};
    hchacha20(key, nonce, out);
    return out;
}

void Poly1305::wipe() noexcept {
    detail::secure_zero_raw(m_r, sizeof(m_r));
    detail::secure_zero_raw(m_h, sizeof(m_h));
    detail::secure_zero_raw(m_pad, sizeof(m_pad));
    detail::secure_zero_raw(m_buf, sizeof(m_buf));
    m_buf_len = 0u;
}

Poly1305::~Poly1305() noexcept {
    wipe();
}

Poly1305::Poly1305(Poly1305&& other) noexcept : m_buf_len(other.m_buf_len) {
    mem_copy(m_r, other.m_r, sizeof(m_r));
    mem_copy(m_h, other.m_h, sizeof(m_h));
    mem_copy(m_pad, other.m_pad, sizeof(m_pad));
    mem_copy(m_buf, other.m_buf, sizeof(m_buf));
    other.wipe();
}

Poly1305& Poly1305::operator=(Poly1305&& other) noexcept {
    if (this != &other) {
        wipe();
        mem_copy(m_r, other.m_r, sizeof(m_r));
        mem_copy(m_h, other.m_h, sizeof(m_h));
        mem_copy(m_pad, other.m_pad, sizeof(m_pad));
        mem_copy(m_buf, other.m_buf, sizeof(m_buf));
        m_buf_len = other.m_buf_len;
        other.wipe();
    }
    return *this;
}

void Poly1305::init(const StaticArray<u8, kKeySize>& key) noexcept {
    const u8* k = key.data();
    m_r[0] = load_le32(k + 0u) & 0x03FFFFFFu;
    m_r[1] = (load_le32(k + 3u) >> 2u) & 0x03FFFF03u;
    m_r[2] = (load_le32(k + 6u) >> 4u) & 0x03FFC0FFu;
    m_r[3] = (load_le32(k + 9u) >> 6u) & 0x03F03FFFu;
    m_r[4] = (load_le32(k + 12u) >> 8u) & 0x000FFFFFu;

    for (usize i = 0u; i < 5u; ++i) m_h[i] = 0u;
    m_pad[0] = load_le32(k + 16u);
    m_pad[1] = load_le32(k + 20u);
    m_pad[2] = load_le32(k + 24u);
    m_pad[3] = load_le32(k + 28u);
    mem_zero(m_buf, sizeof(m_buf));
    m_buf_len = 0u;
}

void Poly1305::process_block(const u8 block[16], bool is_final, usize len) noexcept {
    const u32 r0 = m_r[0];
    const u32 r1 = m_r[1];
    const u32 r2 = m_r[2];
    const u32 r3 = m_r[3];
    const u32 r4 = m_r[4];

    const u32 s1 = r1 * 5u;
    const u32 s2 = r2 * 5u;
    const u32 s3 = r3 * 5u;
    const u32 s4 = r4 * 5u;

    u8 tmp[17] = {};
    mem_copy(tmp, block, len);
    if (!is_final || len > 0u) tmp[len] = 1u;

    u32 h0 = m_h[0] + (load_le32(tmp + 0u) & 0x03FFFFFFu);
    u32 h1 = m_h[1] + ((load_le32(tmp + 3u) >> 2u) & 0x03FFFFFFu);
    u32 h2 = m_h[2] + ((load_le32(tmp + 6u) >> 4u) & 0x03FFFFFFu);
    u32 h3 = m_h[3] + ((load_le32(tmp + 9u) >> 6u) & 0x03FFFFFFu);
    u32 h4 = m_h[4] + ((load_le32(tmp + 12u) >> 8u) | (as<u32>(tmp[16]) << 24u));

    const u64 d0 = as<u64>(h0) * r0 + as<u64>(h1) * s4 + as<u64>(h2) * s3 +
                   as<u64>(h3) * s2 + as<u64>(h4) * s1;
    u64 d1 = as<u64>(h0) * r1 + as<u64>(h1) * r0 + as<u64>(h2) * s4 +
             as<u64>(h3) * s3 + as<u64>(h4) * s2;
    u64 d2 = as<u64>(h0) * r2 + as<u64>(h1) * r1 + as<u64>(h2) * r0 +
             as<u64>(h3) * s4 + as<u64>(h4) * s3;
    u64 d3 = as<u64>(h0) * r3 + as<u64>(h1) * r2 + as<u64>(h2) * r1 +
             as<u64>(h3) * r0 + as<u64>(h4) * s4;
    u64 d4 = as<u64>(h0) * r4 + as<u64>(h1) * r3 + as<u64>(h2) * r2 +
             as<u64>(h3) * r1 + as<u64>(h4) * r0;

    u32 c = as<u32>(d0 >> 26u);
    h0 = as<u32>(d0) & 0x03FFFFFFu;
    d1 += c;
    c = as<u32>(d1 >> 26u);
    h1 = as<u32>(d1) & 0x03FFFFFFu;
    d2 += c;
    c = as<u32>(d2 >> 26u);
    h2 = as<u32>(d2) & 0x03FFFFFFu;
    d3 += c;
    c = as<u32>(d3 >> 26u);
    h3 = as<u32>(d3) & 0x03FFFFFFu;
    d4 += c;
    c = as<u32>(d4 >> 26u);
    h4 = as<u32>(d4) & 0x03FFFFFFu;
    h0 += c * 5u;
    c = h0 >> 26u;
    h0 &= 0x03FFFFFFu;
    h1 += c;

    m_h[0] = h0;
    m_h[1] = h1;
    m_h[2] = h2;
    m_h[3] = h3;
    m_h[4] = h4;
    detail::secure_zero_raw(tmp, sizeof(tmp));
}

void Poly1305::update(ByteRef data) noexcept {
    if (data.empty()) return;
    const usize len = data.size();
    const u8* ptr = data.data();
    usize off = 0u;
    if (m_buf_len > 0u) {
        const usize take = (16u - m_buf_len < len) ? (16u - m_buf_len) : len;
        mem_copy(m_buf + m_buf_len, ptr, take);
        m_buf_len += take;
        off += take;
        if (m_buf_len == 16u) {
            process_block(m_buf, false, 16u);
            m_buf_len = 0u;
        }
    }
    while (off + 16u <= len) {
        process_block(ptr + off, false, 16u);
        off += 16u;
    }
    if (off < len) {
        m_buf_len = len - off;
        mem_copy(m_buf, ptr + off, m_buf_len);
    }
}

void Poly1305::finalize(StaticArray<u8, kTagSize>& tag_out) noexcept {
    if (m_buf_len > 0u) {
        process_block(m_buf, true, m_buf_len);
        m_buf_len = 0u;
    }

    u32 h0 = m_h[0];
    u32 h1 = m_h[1];
    u32 h2 = m_h[2];
    u32 h3 = m_h[3];
    u32 h4 = m_h[4];

    u32 c = h1 >> 26u;
    h1 &= 0x03FFFFFFu;
    h2 += c;
    c = h2 >> 26u;
    h2 &= 0x03FFFFFFu;
    h3 += c;
    c = h3 >> 26u;
    h3 &= 0x03FFFFFFu;
    h4 += c;
    c = h4 >> 26u;
    h4 &= 0x03FFFFFFu;
    h0 += c * 5u;
    c = h0 >> 26u;
    h0 &= 0x03FFFFFFu;
    h1 += c;

    u32 g0 = h0 + 5u;
    c = g0 >> 26u;
    g0 &= 0x03FFFFFFu;
    u32 g1 = h1 + c;
    c = g1 >> 26u;
    g1 &= 0x03FFFFFFu;
    u32 g2 = h2 + c;
    c = g2 >> 26u;
    g2 &= 0x03FFFFFFu;
    u32 g3 = h3 + c;
    c = g3 >> 26u;
    g3 &= 0x03FFFFFFu;
    u32 g4 = h4 + c - (1u << 26u);

    const u32 mask = (g4 >> 31u) - 1u;
    h0 = ct_select_u32(mask, g0, h0);
    h1 = ct_select_u32(mask, g1, h1);
    h2 = ct_select_u32(mask, g2, h2);
    h3 = ct_select_u32(mask, g3, h3);
    h4 = ct_select_u32(mask, g4, h4);

    const u32 f0_in = h0 | (h1 << 26u);
    const u32 f1_in = (h1 >> 6u) | (h2 << 20u);
    const u32 f2_in = (h2 >> 12u) | (h3 << 14u);
    const u32 f3_in = (h3 >> 18u) | (h4 << 8u);

    u8* t = tag_out.data();
    u64 f = as<u64>(f0_in) + m_pad[0];
    store_le32(t + 0u, as<u32>(f));
    f = as<u64>(f1_in) + m_pad[1] + (f >> 32u);
    store_le32(t + 4u, as<u32>(f));
    f = as<u64>(f2_in) + m_pad[2] + (f >> 32u);
    store_le32(t + 8u, as<u32>(f));
    f = as<u64>(f3_in) + m_pad[3] + (f >> 32u);
    store_le32(t + 12u, as<u32>(f));

    wipe();
}

StaticArray<u8, Poly1305::kTagSize> Poly1305::finalize() noexcept {
    StaticArray<u8, kTagSize> tag{};
    finalize(tag);
    return tag;
}

StaticArray<u8, Poly1305::kTagSize> Poly1305::mac(
    const StaticArray<u8, kKeySize>& key, ByteRef msg) noexcept {
    Poly1305 p(key);
    p.update(msg);
    return p.finalize();
}

Error Poly1305::verify(
    const StaticArray<u8, kKeySize>& key, ByteRef msg,
    const StaticArray<u8, kTagSize>& expected_tag) noexcept {
    StaticArray<u8, kTagSize> computed = mac(key, msg);
    const bool ok = ct_equal(computed.as_ref(), expected_tag.as_ref());
    secure_zero(computed.as_mut_ref());
    return ok ? Error::ok() : Error{ErrorCode::VerificationFailed};
}

Error chacha20_poly1305_encrypt(
    const StaticArray<u8, kChaCha20KeySize>& key,
    const StaticArray<u8, kChaCha20NonceSize>& nonce,
    ByteRef aad, ByteRef plaintext,
    MutByteRef ciphertext,
    StaticArray<u8, kPoly1305TagSize>& tag_out) noexcept {
    if (plaintext.size() != ciphertext.size()) return Error{ErrorCode::InvalidArgument};
    KEEL_TRY(chacha20_xor(key, 1u, nonce, plaintext, ciphertext));
    compute_aead_tag(key, nonce, aad, ByteRef(ciphertext.data(), ciphertext.size()), tag_out);
    return Error::ok();
}

Error chacha20_poly1305_decrypt(
    const StaticArray<u8, kChaCha20KeySize>& key,
    const StaticArray<u8, kChaCha20NonceSize>& nonce,
    ByteRef aad, ByteRef ciphertext,
    const StaticArray<u8, kPoly1305TagSize>& tag,
    MutByteRef plaintext) noexcept {
    if (ciphertext.size() != plaintext.size()) return Error{ErrorCode::InvalidArgument};
    StaticArray<u8, kPoly1305TagSize> expected{};
    compute_aead_tag(key, nonce, aad, ciphertext, expected);
    const bool ok = ct_equal(expected.as_ref(), tag.as_ref());
    secure_zero(expected.as_mut_ref());
    if (!ok) {
        if (!plaintext.empty()) secure_zero(plaintext);
        return Error{ErrorCode::VerificationFailed};
    }
    return chacha20_xor(key, 1u, nonce, ciphertext, plaintext);
}

Error xchacha20_poly1305_encrypt(
    const StaticArray<u8, kChaCha20KeySize>& key,
    const StaticArray<u8, kXChaCha20NonceSize>& nonce,
    ByteRef aad, ByteRef plaintext,
    MutByteRef ciphertext,
    StaticArray<u8, kPoly1305TagSize>& tag_out) noexcept {
    StaticArray<u8, kHChaCha20NonceSize> n16{};
    mem_copy(n16.data(), nonce.data(), 16u);
    StaticArray<u8, kChaCha20KeySize> subkey = hchacha20(key, n16);
    StaticArray<u8, kChaCha20NonceSize> subnonce{};
    mem_copy(subnonce.data() + 4u, nonce.data() + 16u, 8u);
    const Error err = chacha20_poly1305_encrypt(subkey, subnonce, aad, plaintext, ciphertext, tag_out);
    secure_zero(subkey.as_mut_ref());
    secure_zero(subnonce.as_mut_ref());
    secure_zero(n16.as_mut_ref());
    return err;
}

Error xchacha20_poly1305_decrypt(
    const StaticArray<u8, kChaCha20KeySize>& key,
    const StaticArray<u8, kXChaCha20NonceSize>& nonce,
    ByteRef aad, ByteRef ciphertext,
    const StaticArray<u8, kPoly1305TagSize>& tag,
    MutByteRef plaintext) noexcept {
    StaticArray<u8, kHChaCha20NonceSize> n16{};
    mem_copy(n16.data(), nonce.data(), 16u);
    StaticArray<u8, kChaCha20KeySize> subkey = hchacha20(key, n16);
    StaticArray<u8, kChaCha20NonceSize> subnonce{};
    mem_copy(subnonce.data() + 4u, nonce.data() + 16u, 8u);
    const Error err = chacha20_poly1305_decrypt(subkey, subnonce, aad, ciphertext, tag, plaintext);
    secure_zero(subkey.as_mut_ref());
    secure_zero(subnonce.as_mut_ref());
    secure_zero(n16.as_mut_ref());
    return err;
}

} // namespace keel::crypto
