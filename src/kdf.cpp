#include "keel/crypto/kdf.h"

#include "keel/arena.h"
#include "keel/crypto/ct.h"
#include "keel/crypto/hmac.h"

namespace keel::crypto {

Array<u8> hkdf_extract(DigestAlgorithm alg, ByteRef salt, ByteRef ikm, Allocator* alloc) {
    if (salt.empty()) {
        u8 zero_salt[kMaxDigestSize] = {};
        const usize hash_len = digest_output_size(alg);
        return Hmac::compute(alg, ByteRef(zero_salt, hash_len), ikm, alloc);
    }
    return Hmac::compute(alg, salt, ikm, alloc);
}

Result<Array<u8>> hkdf_expand(
    DigestAlgorithm alg, ByteRef prk, ByteRef info, usize out_len, Allocator* alloc) {
    const usize hash_len = digest_output_size(alg);
    if (prk.size() < hash_len) return Error{ErrorCode::InvalidArgument};
    if (out_len > 255u * hash_len) return Error{ErrorCode::InvalidArgument};

    Array<u8> okm(alloc);
    okm.reserve(out_len);
    if (out_len == 0u) return okm;

    const usize n = (out_len + hash_len - 1u) / hash_len;
    u8 t_prev[kMaxDigestSize];
    usize t_len = 0u;

    Hmac mac(alg, prk);
    for (usize i = 1u; i <= n; ++i) {
        mac.reset();
        if (t_len > 0u) {
            mac.update(ByteRef(t_prev, t_len));
        }
        if (!info.empty()) {
            mac.update(info);
        }
        const u8 ctr = as<u8>(i);
        mac.update(ByteRef(&ctr, 1u));
        KEEL_ASSERT(mac.finalize_into(MutByteRef(t_prev, hash_len)).is_ok());
        t_len = hash_len;

        const usize need = out_len - okm.size();
        const usize take = (need < t_len) ? need : t_len;
        for (usize j = 0u; j < take; ++j) {
            okm.push_back(t_prev[j]);
        }
    }

    detail::secure_zero_raw(t_prev, sizeof(t_prev));
    return okm;
}

Result<Array<u8>> hkdf(
    DigestAlgorithm alg,
    ByteRef salt,
    ByteRef ikm,
    ByteRef info,
    usize out_len,
    Allocator* alloc) {
    ArenaTemp scratch = get_scratch(alloc);
    Array<u8> prk = hkdf_extract(alg, salt, ikm, scratch.allocator());
    auto out = hkdf_expand(alg, prk.as_ref(), info, out_len, alloc);
    secure_zero(prk.as_mut_ref());
    return out;
}

Result<Array<u8>> pbkdf2_hmac(
    DigestAlgorithm alg,
    ByteRef password,
    ByteRef salt,
    u32 iterations,
    usize out_len,
    Allocator* alloc) {
    if (iterations == 0u) return Error{ErrorCode::InvalidArgument};

    Array<u8> dk(alloc);
    dk.reserve(out_len);
    if (out_len == 0u) return dk;

    const usize hash_len = digest_output_size(alg);
    const usize blocks = (out_len + hash_len - 1u) / hash_len;

    u8 u_buf[kMaxDigestSize];
    u8 t_buf[kMaxDigestSize];
    Hmac mac(alg, password);

    for (usize b = 1u; b <= blocks; ++b) {
        const u32 blk_idx = as<u32>(b);
        const u8 idx_be[4] = {
            as<u8>((blk_idx >> 24u) & 0xFFu),
            as<u8>((blk_idx >> 16u) & 0xFFu),
            as<u8>((blk_idx >> 8u) & 0xFFu),
            as<u8>(blk_idx & 0xFFu),
        };

        mac.reset();
        if (!salt.empty()) mac.update(salt);
        mac.update(ByteRef(idx_be, 4u));
        KEEL_ASSERT(mac.finalize_into(MutByteRef(u_buf, hash_len)).is_ok());

        for (usize j = 0u; j < hash_len; ++j) {
            t_buf[j] = u_buf[j];
        }

        for (u32 it = 1u; it < iterations; ++it) {
            mac.reset();
            mac.update(ByteRef(u_buf, hash_len));
            KEEL_ASSERT(mac.finalize_into(MutByteRef(u_buf, hash_len)).is_ok());
            for (usize j = 0u; j < hash_len; ++j) {
                t_buf[j] = as<u8>(t_buf[j] ^ u_buf[j]);
            }
        }

        const usize need = out_len - dk.size();
        const usize take = (need < hash_len) ? need : hash_len;
        for (usize j = 0u; j < take; ++j) {
            dk.push_back(t_buf[j]);
        }
    }

    detail::secure_zero_raw(u_buf, sizeof(u_buf));
    detail::secure_zero_raw(t_buf, sizeof(t_buf));
    return dk;
}

} // namespace keel::crypto
