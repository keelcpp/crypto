#include "keel/crypto/box.h"

#include "keel/arena.h"
#include "keel/crypto/chacha20.h"
#include "keel/crypto/ct.h"
#include "keel/crypto/curve25519.h"
#include "keel/crypto/kdf.h"
#include "keel/crypto/random.h"
#include "keel/memory.h"

namespace keel::crypto {

namespace {

constexpr StringRef kSealedBoxInfo = "keel-sealed-box-v1";

Error derive_sealed_box_keys(const StaticArray<u8, 32u>& ephem_pub,
                             const StaticArray<u8, 32u>& recipient_pub,
                             const StaticArray<u8, 32u>& shared,
                             StaticArray<u8, 32u>& key_out,
                             StaticArray<u8, 24u>& nonce_out) {
    u8 salt[64];
    mem_copy(salt, ephem_pub.data(), 32u);
    mem_copy(salt + 32u, recipient_pub.data(), 32u);
    const ByteRef info_ref(reinterpret_cast<const u8*>(kSealedBoxInfo.data()),
                           kSealedBoxInfo.size());
    ArenaTemp scratch = get_scratch();
    auto okm = hkdf(DigestAlgorithm::Sha256, ByteRef(salt, 64u),
                    shared.as_ref(), info_ref, 56u, scratch.allocator());
    detail::secure_zero_raw(salt, sizeof(salt));
    if (!okm.is_ok()) return okm.error();

    mem_copy(key_out.data(), okm.value().data(), 32u);
    mem_copy(nonce_out.data(), okm.value().data() + 32u, 24u);
    secure_zero(okm.value().as_mut_ref());
    return Error::ok();
}

} // namespace

Result<Array<u8>> secret_box_seal(const StaticArray<u8, kSecretBoxKeySize>& key,
                                  ByteRef plaintext,
                                  ByteRef aad,
                                  Allocator* alloc) {
    if (plaintext.size() > Limits<usize>::kMax - kSecretBoxOverhead) {
        return Error{ErrorCode::Overflow};
    }
    StaticArray<u8, 24u> nonce{};
    KEEL_TRY(random_bytes(nonce.as_mut_ref()));

    Array<u8> out(kSecretBoxOverhead + plaintext.size(), u8{0u}, alloc);
    mem_copy(out.data(), nonce.data(), 24u);
    MutByteRef ct(out.data() + 24u, plaintext.size());
    StaticArray<u8, 16u> tag{};

    const Error err = xchacha20_poly1305_encrypt(key, nonce, aad, plaintext, ct, tag);
    secure_zero(nonce.as_mut_ref());
    if (!err.is_ok()) {
        secure_zero(out.as_mut_ref());
        return err;
    }
    mem_copy(out.data() + 24u + plaintext.size(), tag.data(), 16u);
    return out;
}

Result<Array<u8>> secret_box_open(const StaticArray<u8, kSecretBoxKeySize>& key,
                                  ByteRef sealed,
                                  ByteRef aad,
                                  Allocator* alloc) {
    if (sealed.size() < kSecretBoxOverhead) return Error{ErrorCode::InvalidData};
    const usize pt_len = sealed.size() - kSecretBoxOverhead;
    StaticArray<u8, 24u> nonce{};
    mem_copy(nonce.data(), sealed.data(), 24u);
    const ByteRef ct(sealed.data() + 24u, pt_len);
    StaticArray<u8, 16u> tag{};
    mem_copy(tag.data(), sealed.data() + 24u + pt_len, 16u);

    Array<u8> pt(pt_len, u8{0u}, alloc);
    const Error err = xchacha20_poly1305_decrypt(key, nonce, aad, ct, tag, pt.as_mut_ref());
    if (!err.is_ok()) {
        secure_zero(pt.as_mut_ref());
        return err;
    }
    return pt;
}

Result<Array<u8>> sealed_box_seal(const StaticArray<u8, 32u>& recipient_public,
                                  ByteRef plaintext,
                                  ByteRef aad,
                                  Allocator* alloc) {
    if (plaintext.size() > Limits<usize>::kMax - kSealedBoxOverhead) {
        return Error{ErrorCode::Overflow};
    }
    KEEL_TRY_ASSIGN(X25519KeyPair ephem, generate_x25519_keypair());

    StaticArray<u8, 32u> shared{};
    const Error dh_err = x25519(ephem.secret_key, recipient_public, shared);
    if (!dh_err.is_ok()) {
        secure_zero(shared.as_mut_ref());
        return dh_err;
    }

    StaticArray<u8, 32u> sym_key{};
    StaticArray<u8, 24u> nonce{};
    const Error kdf_err = derive_sealed_box_keys(ephem.public_key, recipient_public,
                                                 shared, sym_key, nonce);
    secure_zero(shared.as_mut_ref());
    if (!kdf_err.is_ok()) {
        secure_zero(sym_key.as_mut_ref());
        secure_zero(nonce.as_mut_ref());
        return kdf_err;
    }

    Array<u8> out(kSealedBoxOverhead + plaintext.size(), u8{0u}, alloc);
    mem_copy(out.data(), ephem.public_key.data(), 32u);
    MutByteRef ct(out.data() + 32u, plaintext.size());
    StaticArray<u8, 16u> tag{};

    const Error enc_err = xchacha20_poly1305_encrypt(sym_key, nonce, aad, plaintext, ct, tag);
    secure_zero(sym_key.as_mut_ref());
    secure_zero(nonce.as_mut_ref());
    if (!enc_err.is_ok()) {
        secure_zero(out.as_mut_ref());
        return enc_err;
    }
    mem_copy(out.data() + 32u + plaintext.size(), tag.data(), 16u);
    return out;
}

Result<Array<u8>> sealed_box_open(const StaticArray<u8, 32u>& recipient_secret,
                                  const StaticArray<u8, 32u>& recipient_public,
                                  ByteRef sealed,
                                  ByteRef aad,
                                  Allocator* alloc) {
    if (sealed.size() < kSealedBoxOverhead) {
        return Error{ErrorCode::InvalidData};
    }
    StaticArray<u8, 32u> ephem_pub{};
    mem_copy(ephem_pub.data(), sealed.data(), 32u);
    const usize pt_len = sealed.size() - kSealedBoxOverhead;
    const ByteRef ct(sealed.data() + 32u, pt_len);
    StaticArray<u8, 16u> tag{};
    mem_copy(tag.data(), sealed.data() + 32u + pt_len, 16u);

    StaticArray<u8, 32u> shared{};
    const Error dh_err = x25519(recipient_secret, ephem_pub, shared);
    if (!dh_err.is_ok()) {
        secure_zero(shared.as_mut_ref());
        return dh_err;
    }

    StaticArray<u8, 32u> sym_key{};
    StaticArray<u8, 24u> nonce{};
    const Error kdf_err = derive_sealed_box_keys(ephem_pub, recipient_public, shared, sym_key, nonce);
    secure_zero(shared.as_mut_ref());
    if (!kdf_err.is_ok()) {
        secure_zero(sym_key.as_mut_ref());
        secure_zero(nonce.as_mut_ref());
        return kdf_err;
    }

    Array<u8> pt(pt_len, u8{0u}, alloc);
    const Error dec_err = xchacha20_poly1305_decrypt(sym_key, nonce, aad, ct, tag, pt.as_mut_ref());
    secure_zero(sym_key.as_mut_ref());
    secure_zero(nonce.as_mut_ref());
    if (!dec_err.is_ok()) {
        secure_zero(pt.as_mut_ref());
        return dec_err;
    }
    return pt;
}

} // namespace keel::crypto
