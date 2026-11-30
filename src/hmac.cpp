#include "keel/crypto/hmac.h"

#include "keel/crypto/ct.h"
#include "keel/memory.h"

namespace keel::crypto {

Hmac::Hmac(DigestAlgorithm alg, ByteRef key) noexcept
    : m_alg(alg), m_block_size(digest_block_size(alg)), m_inner(alg) {
    u8 key_block[kMaxDigestBlockSize] = {};

    if (key.size() > m_block_size) {
        Digest kd(alg);
        kd.update(key);
        KEEL_ASSERT(kd.finalize_into(MutByteRef(key_block, m_block_size)).is_ok());
    } else {
        for (usize i = 0u; i < key.size(); ++i) {
            key_block[i] = key[i];
        }
    }

    mem_zero(m_ipad, sizeof(m_ipad));
    mem_zero(m_opad, sizeof(m_opad));
    for (usize i = 0u; i < m_block_size; ++i) {
        m_ipad[i] = as<u8>(key_block[i] ^ 0x36u);
        m_opad[i] = as<u8>(key_block[i] ^ 0x5Cu);
    }
    detail::secure_zero_raw(key_block, sizeof(key_block));
    reset();
}

Hmac::~Hmac() noexcept {
    detail::secure_zero_raw(m_ipad, sizeof(m_ipad));
    detail::secure_zero_raw(m_opad, sizeof(m_opad));
}

Hmac::Hmac(Hmac&& other) noexcept
    : m_alg(other.m_alg), m_block_size(other.m_block_size), m_inner(other.m_inner) {
    mem_copy(m_ipad, other.m_ipad, sizeof(m_ipad));
    mem_copy(m_opad, other.m_opad, sizeof(m_opad));
    detail::secure_zero_raw(other.m_ipad, sizeof(other.m_ipad));
    detail::secure_zero_raw(other.m_opad, sizeof(other.m_opad));
    other.m_inner.reset();
}

Hmac& Hmac::operator=(Hmac&& other) noexcept {
    if (this != &other) {
        detail::secure_zero_raw(m_ipad, sizeof(m_ipad));
        detail::secure_zero_raw(m_opad, sizeof(m_opad));
        m_alg = other.m_alg;
        m_block_size = other.m_block_size;
        mem_copy(m_ipad, other.m_ipad, sizeof(m_ipad));
        mem_copy(m_opad, other.m_opad, sizeof(m_opad));
        m_inner = other.m_inner;
        detail::secure_zero_raw(other.m_ipad, sizeof(other.m_ipad));
        detail::secure_zero_raw(other.m_opad, sizeof(other.m_opad));
        other.m_inner.reset();
    }
    return *this;
}

Hmac Hmac::clone() const noexcept {
    Hmac copy(m_alg, ByteRef{});
    copy.m_block_size = m_block_size;
    mem_copy(copy.m_ipad, m_ipad, sizeof(m_ipad));
    mem_copy(copy.m_opad, m_opad, sizeof(m_opad));
    copy.m_inner = m_inner;
    return copy;
}

void Hmac::reset() noexcept {
    m_inner.reset();
    m_inner.update(ByteRef(m_ipad, m_block_size));
}

void Hmac::update(ByteRef data) noexcept { m_inner.update(data); }

Error Hmac::finalize_into(MutByteRef out) noexcept {
    const usize sz = output_size();
    if (out.size() < sz) return Error{ErrorCode::InvalidArgument};

    u8 inner_hash[kMaxDigestSize];
    KEEL_TRY(m_inner.finalize_into(MutByteRef(inner_hash, sz)));

    Digest outer(m_alg);
    outer.update(ByteRef(m_opad, m_block_size));
    outer.update(ByteRef(inner_hash, sz));
    const Error err = outer.finalize_into(out);

    detail::secure_zero_raw(inner_hash, sizeof(inner_hash));
    reset();
    return err;
}

Array<u8> Hmac::finalize(Allocator* alloc) {
    Array<u8> out(output_size(), u8{0u}, alloc);
    KEEL_ASSERT(finalize_into(out.as_mut_ref()).is_ok());
    return out;
}

Array<u8> Hmac::compute(DigestAlgorithm alg, ByteRef key, ByteRef data, Allocator* alloc) {
    Hmac h(alg, key);
    h.update(data);
    return h.finalize(alloc);
}

Error Hmac::verify(DigestAlgorithm alg, ByteRef key, ByteRef data, ByteRef expected_tag) noexcept {
    const usize sz = digest_output_size(alg);
    if (expected_tag.size() != sz) return Error{ErrorCode::VerificationFailed};
    u8 computed[kMaxDigestSize];
    Hmac h(alg, key);
    h.update(data);
    KEEL_ASSERT(h.finalize_into(MutByteRef(computed, sz)).is_ok());
    const bool ok = ct_equal(ByteRef(computed, sz), expected_tag);
    detail::secure_zero_raw(computed, sizeof(computed));
    return ok ? Error::ok() : Error{ErrorCode::VerificationFailed};
}

} // namespace keel::crypto
