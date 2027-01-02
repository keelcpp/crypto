#include "keel/crypto.h"
#include "keel/format.h"
#include "keel/io.h"
#include "keel/memory_diag.h"
#include "keel/number.h"

namespace {

using namespace keel;
using namespace keel::crypto;

i32 g_failures = 0;

void check_eq_str(StringRef label, StringRef got, StringRef expected) {
    if (got != expected) {
        const String msg = format("FAIL {}: got={} expected={}\n", label, got, expected);
        stderr_write(msg.as_ref());
        ++g_failures;
    }
}

void check_true(StringRef label, bool cond) {
    if (!cond) {
        const String msg = format("FAIL {}\n", label);
        stderr_write(msg.as_ref());
        ++g_failures;
    }
}

Array<u8> hex_bytes(StringRef hex) {
    auto res = from_hex(hex);
    check_true("from_hex valid", res.is_ok());
    return res.is_ok() ? keel::move(res.value()) : Array<u8>();
}

template <usize N>
StaticArray<u8, N> hex_fixed(StringRef hex) {
    const Array<u8> b = hex_bytes(hex);
    StaticArray<u8, N> out{};
    check_true("hex_fixed size", b.size() == N);
    if (b.size() == N) {
        mem_copy(out.data(), b.data(), N);
    }
    return out;
}

template <usize N>
Result<StaticArray<u8, N>> try_hex_fixed(StringRef hex) {
    KEEL_TRY_ASSIGN(const Array<u8> b, from_hex(hex));
    if (b.size() != N) return Error{ErrorCode::InvalidData};
    StaticArray<u8, N> out{};
    mem_copy(out.data(), b.data(), N);
    return out;
}

void test_ct_and_hex() {
    u8 a[4] = {0xDEu, 0xADu, 0xBEu, 0xEFu};
    u8 b[4] = {0xDEu, 0xADu, 0xBEu, 0xEFu};
    u8 c[4] = {0xDEu, 0xADu, 0xBEu, 0xEEu};

    check_true("ct_equal same", ct_equal(ByteRef(a, 4u), ByteRef(b, 4u)));
    check_true("ct_equal diff", !ct_equal(ByteRef(a, 4u), ByteRef(c, 4u)));
    check_true("ct_equal len", !ct_equal(ByteRef(a, 4u), ByteRef(b, 3u)));

    check_eq_str("to_hex lower", to_hex(ByteRef(a, 4u)).as_ref(), "deadbeef");
    check_eq_str("to_hex upper", to_hex(ByteRef(a, 4u), true).as_ref(), "DEADBEEF");

    auto parsed = from_hex("DeAdBeEf");
    check_true("from_hex ok", parsed.is_ok() && ct_equal(parsed.value().as_ref(), ByteRef(a, 4u)));
    check_true("from_hex odd", from_hex("abc").error().code == ErrorCode::InvalidData);
    check_true("from_hex bad", from_hex("zz").error().code == ErrorCode::InvalidData);

    secure_zero(MutByteRef(a, 4u));
    check_true("secure_zero", a[0] == 0u && a[1] == 0u && a[2] == 0u && a[3] == 0u);
}

void test_md2_rfc1319() {
    check_eq_str("MD2 empty", to_hex(md2(StringRef("")).as_ref()).as_ref(),
                 "8350e5a3e24c153df2275c9f80692773");
    check_eq_str("MD2 a", to_hex(md2(StringRef("a")).as_ref()).as_ref(),
                 "32ec01ec4a6dac72c0ab96fb34c0b5d1");
    check_eq_str("MD2 abc", to_hex(md2(StringRef("abc")).as_ref()).as_ref(),
                 "da853b0d3f88d99b30283a69e6ded6bb");
    check_eq_str("MD2 message digest", to_hex(md2(StringRef("message digest")).as_ref()).as_ref(),
                 "ab4f496bfb2a530b219ff33031fe06b0");
    check_eq_str("MD2 a-z", to_hex(md2(StringRef("abcdefghijklmnopqrstuvwxyz")).as_ref()).as_ref(),
                 "4e8ddff3650292ab5a4108c3aa47940b");
    check_eq_str("MD2 alnum",
                 to_hex(md2(StringRef("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")).as_ref()).as_ref(),
                 "da33def2a42df13975352846c30338cd");
    check_eq_str("MD2 digits80",
                 to_hex(md2(StringRef("12345678901234567890123456789012345678901234567890123456789012345678901234567890")).as_ref()).as_ref(),
                 "d5976f79d83d3a0dc9806c3c66f3efd8");
}

void test_md5_rfc1321() {
    check_eq_str("MD5 empty", to_hex(md5(StringRef("")).as_ref()).as_ref(),
                 "d41d8cd98f00b204e9800998ecf8427e");
    check_eq_str("MD5 a", to_hex(md5(StringRef("a")).as_ref()).as_ref(),
                 "0cc175b9c0f1b6a831c399e269772661");
    check_eq_str("MD5 abc", to_hex(md5(StringRef("abc")).as_ref()).as_ref(),
                 "900150983cd24fb0d6963f7d28e17f72");
    check_eq_str("MD5 message digest", to_hex(md5(StringRef("message digest")).as_ref()).as_ref(),
                 "f96b697d7cb7938d525a2f31aaf161d0");
    check_eq_str("MD5 a-z", to_hex(md5(StringRef("abcdefghijklmnopqrstuvwxyz")).as_ref()).as_ref(),
                 "c3fcd3d76192e4007dfb496cca67e13b");
    check_eq_str("MD5 alnum",
                 to_hex(md5(StringRef("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")).as_ref()).as_ref(),
                 "d174ab98d277d9f5a5611c2c9f419d9f");
    check_eq_str("MD5 digits80",
                 to_hex(md5(StringRef("12345678901234567890123456789012345678901234567890123456789012345678901234567890")).as_ref()).as_ref(),
                 "57edf4a22be3c955ac49da2e2107b67a");
}

void test_sha1_fips() {
    check_eq_str("SHA1 empty", to_hex(sha1(StringRef("")).as_ref()).as_ref(),
                 "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    check_eq_str("SHA1 abc", to_hex(sha1(StringRef("abc")).as_ref()).as_ref(),
                 "a9993e364706816aba3e25717850c26c9cd0d89d");
    check_eq_str("SHA1 448bit",
                 to_hex(sha1(StringRef("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")).as_ref()).as_ref(),
                 "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
    // 1,000,000 'a' bytes
    Sha1 million;
    u8 chunk[1000];
    for (usize i = 0u; i < 1000u; ++i) chunk[i] = as<u8>('a');
    for (usize i = 0u; i < 1000u; ++i) million.update(ByteRef(chunk, 1000u));
    check_eq_str("SHA1 1M a", to_hex(million.finalize().as_ref()).as_ref(),
                 "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
}

void test_sha2_fips() {
    // SHA-224
    check_eq_str("SHA224 empty", to_hex(sha224(StringRef("")).as_ref()).as_ref(),
                 "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f");
    check_eq_str("SHA224 abc", to_hex(sha224(StringRef("abc")).as_ref()).as_ref(),
                 "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7");
    check_eq_str("SHA224 448bit",
                 to_hex(sha224(StringRef("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")).as_ref()).as_ref(),
                 "75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525");

    // SHA-256
    check_eq_str("SHA256 empty", to_hex(sha256(StringRef("")).as_ref()).as_ref(),
                 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    check_eq_str("SHA256 abc", to_hex(sha256(StringRef("abc")).as_ref()).as_ref(),
                 "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    check_eq_str("SHA256 448bit",
                 to_hex(sha256(StringRef("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")).as_ref()).as_ref(),
                 "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    Sha256 m256;
    u8 chunk[1000];
    for (usize i = 0u; i < 1000u; ++i) chunk[i] = as<u8>('a');
    for (usize i = 0u; i < 1000u; ++i) m256.update(ByteRef(chunk, 1000u));
    check_eq_str("SHA256 1M a", to_hex(m256.finalize().as_ref()).as_ref(),
                 "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");

    // SHA-384
    check_eq_str("SHA384 empty", to_hex(sha384(StringRef("")).as_ref()).as_ref(),
                 "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b");
    check_eq_str("SHA384 abc", to_hex(sha384(StringRef("abc")).as_ref()).as_ref(),
                 "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
    check_eq_str("SHA384 896bit",
                 to_hex(sha384(StringRef("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu")).as_ref()).as_ref(),
                 "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039");

    // SHA-512
    check_eq_str("SHA512 empty", to_hex(sha512(StringRef("")).as_ref()).as_ref(),
                 "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");
    check_eq_str("SHA512 abc", to_hex(sha512(StringRef("abc")).as_ref()).as_ref(),
                 "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
    check_eq_str("SHA512 896bit",
                 to_hex(sha512(StringRef("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu")).as_ref()).as_ref(),
                 "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909");
}

void test_polymorphic_digest_and_streaming() {
    auto d = Digest::create("sha256");
    check_true("create sha256", d.is_ok() && d.value().algorithm() == DigestAlgorithm::Sha256);
    check_eq_str("alg name", d.value().algorithm_name(), "SHA-256");
    check_true("bad alg", Digest::create("UNKNOWN-999").error().code == ErrorCode::InvalidArgument);

    // Stream byte-by-byte vs one-shot and verify auto-reset after finalize
    const StringRef msg = "The quick brown fox jumps over the lazy dog";
    for (usize i = 0u; i < msg.size(); ++i) {
        d.value().update(ByteRef(reinterpret_cast<const u8*>(msg.data() + i), 1u));
    }
    const Array<u8> h1 = d.value().finalize();
    check_eq_str("streaming sha256", to_hex(h1.as_ref()).as_ref(),
                 "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592");

    // Second finalize immediately after reset must match empty hash
    const Array<u8> h_empty = d.value().finalize();
    check_eq_str("auto-reset sha256", to_hex(h_empty.as_ref()).as_ref(),
                 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    // Copy mid-stream
    Digest d2(DigestAlgorithm::Sha512);
    d2.update(StringRef("abc"));
    Digest d3 = d2;
    d3.update(StringRef("def"));
    check_eq_str("copy original", to_hex(d2.finalize().as_ref()).as_ref(),
                 to_hex(sha512(StringRef("abc")).as_ref()).as_ref());
    check_eq_str("copy fork", to_hex(d3.finalize().as_ref()).as_ref(),
                 to_hex(sha512(StringRef("abcdef")).as_ref()).as_ref());
}

void test_hmac_rfc4231() {
    // Test Case 1: key = 20x 0x0b, data = "Hi There"
    const Array<u8> k1 = hex_bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    const StringRef d1 = "Hi There";
    const ByteRef d1_bytes(reinterpret_cast<const u8*>(d1.data()), d1.size());
    check_eq_str("HMAC-SHA256 TC1",
                 to_hex(Hmac::compute(DigestAlgorithm::Sha256, k1.as_ref(), d1_bytes).as_ref()).as_ref(),
                 "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    check_eq_str("HMAC-SHA384 TC1",
                 to_hex(Hmac::compute(DigestAlgorithm::Sha384, k1.as_ref(), d1_bytes).as_ref()).as_ref(),
                 "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6");
    check_eq_str("HMAC-SHA512 TC1",
                 to_hex(Hmac::compute(DigestAlgorithm::Sha512, k1.as_ref(), d1_bytes).as_ref()).as_ref(),
                 "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854");

    // Test Case 6: key longer than block size (131 bytes of 0xaa)
    Array<u8> k6;
    k6.resize(131u);
    for (usize i = 0u; i < 131u; ++i) k6[i] = 0xAAu;
    const StringRef d6 = "Test Using Larger Than Block-Size Key - Hash Key First";
    const ByteRef d6_bytes(reinterpret_cast<const u8*>(d6.data()), d6.size());
    check_eq_str("HMAC-SHA256 TC6",
                 to_hex(Hmac::compute(DigestAlgorithm::Sha256, k6.as_ref(), d6_bytes).as_ref()).as_ref(),
                 "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    check_eq_str("HMAC-SHA512 TC6",
                 to_hex(Hmac::compute(DigestAlgorithm::Sha512, k6.as_ref(), d6_bytes).as_ref()).as_ref(),
                 "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598");

    const Array<u8> expected_tag = hex_bytes("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    check_true("HMAC verify ok", Hmac::verify(DigestAlgorithm::Sha256, k6.as_ref(), d6_bytes, expected_tag.as_ref()).is_ok());
    Array<u8> bad_tag = expected_tag.clone();
    bad_tag[0] ^= 1u;
    check_true("HMAC verify bad", Hmac::verify(DigestAlgorithm::Sha256, k6.as_ref(), d6_bytes, bad_tag.as_ref()).code == ErrorCode::VerificationFailed);

    // Move & clone semantics preserve keyed streaming state
    Hmac hm1(DigestAlgorithm::Sha256, k6.as_ref());
    hm1.update(d6_bytes.slice(0u, 10u));
    Hmac hm_fork = hm1.clone();
    Hmac hm2 = keel::move(hm1);
    hm2.update(d6_bytes.slice(10u));
    hm_fork.update(d6_bytes.slice(10u));
    check_true("HMAC move ok", ct_equal(hm2.finalize().as_ref(), expected_tag.as_ref()));
    check_true("HMAC clone ok", ct_equal(hm_fork.finalize().as_ref(), expected_tag.as_ref()));
}

void test_kdf_rfcs() {
    // RFC 5869 HKDF-SHA256 Test Case 1
    const Array<u8> ikm1 = hex_bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    const Array<u8> salt1 = hex_bytes("000102030405060708090a0b0c");
    const Array<u8> info1 = hex_bytes("f0f1f2f3f4f5f6f7f8f9");
    const auto okm1 = hkdf(DigestAlgorithm::Sha256, salt1.as_ref(), ikm1.as_ref(), info1.as_ref(), 42u);
    check_true("HKDF TC1 has value", okm1.is_ok());
    if (okm1.is_ok()) {
        check_eq_str("HKDF TC1", to_hex(okm1.value().as_ref()).as_ref(),
                     "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    }

    // RFC 5869 HKDF-SHA256 Test Case 3 (empty salt & info)
    const auto okm3 = hkdf(DigestAlgorithm::Sha256, ByteRef(), ikm1.as_ref(), ByteRef(), 42u);
    check_true("HKDF TC3 has value", okm3.is_ok());
    if (okm3.is_ok()) {
        check_eq_str("HKDF TC3", to_hex(okm3.value().as_ref()).as_ref(),
                     "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");
    }

    // RFC 6070 PBKDF2-HMAC-SHA1 Test Case 1 & 2
    const StringRef pw = "password";
    const StringRef st = "salt";
    const ByteRef pw_b(reinterpret_cast<const u8*>(pw.data()), pw.size());
    const ByteRef st_b(reinterpret_cast<const u8*>(st.data()), st.size());

    const auto dk1 = pbkdf2_hmac(DigestAlgorithm::Sha1, pw_b, st_b, 1u, 20u);
    check_true("PBKDF2 TC1", dk1.is_ok());
    if (dk1.is_ok()) {
        check_eq_str("PBKDF2 TC1 hex", to_hex(dk1.value().as_ref()).as_ref(),
                     "0c60c80f961f0e71f3a9b524af6012062fe037a6");
    }
    const auto dk2 = pbkdf2_hmac(DigestAlgorithm::Sha1, pw_b, st_b, 2u, 20u);
    check_true("PBKDF2 TC2", dk2.is_ok());
    if (dk2.is_ok()) {
        check_eq_str("PBKDF2 TC2 hex", to_hex(dk2.value().as_ref()).as_ref(),
                     "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957");
    }
    const auto dk3 = pbkdf2_hmac(DigestAlgorithm::Sha1, pw_b, st_b, 4096u, 20u);
    check_true("PBKDF2 TC3", dk3.is_ok());
    if (dk3.is_ok()) {
        check_eq_str("PBKDF2 TC3 hex", to_hex(dk3.value().as_ref()).as_ref(),
                     "4b007901b765489abead49d926f721d065a429c1");
    }
    check_true("PBKDF2 iter=0 rejected",
               pbkdf2_hmac(DigestAlgorithm::Sha1, pw_b, st_b, 0u, 20u).error().code == ErrorCode::InvalidArgument);
}

void test_aes_fips197_and_modes() {
    // FIPS-197 Appendix C.1 (AES-128), C.2 (AES-192), C.3 (AES-256)
    const StaticArray<u8, 16u> pt = hex_fixed<16u>("00112233445566778899aabbccddeeff");

    {
        const Array<u8> k128 = hex_bytes("000102030405060708090a0b0c0d0e0f");
        auto aes_res = Aes::create(k128.as_ref());
        check_true("AES-128 init", aes_res.is_ok() && aes_res.value().rounds() == 10u);
        StaticArray<u8, 16u> ct = aes_res.value().encrypt_block(pt);
        check_eq_str("FIPS-197 AES-128 enc", to_hex(ct.as_ref()).as_ref(),
                     "69c4e0d86a7b0430d8cdb78070b4c55a");
        StaticArray<u8, 16u> dec = aes_res.value().decrypt_block(ct);
        check_eq_str("FIPS-197 AES-128 dec", to_hex(dec.as_ref()).as_ref(),
                     "00112233445566778899aabbccddeeff");
    }
    {
        const Array<u8> k192 = hex_bytes("000102030405060708090a0b0c0d0e0f1011121314151617");
        Aes aes;
        check_true("AES-192 init", aes.init(k192.as_ref()).is_ok() && aes.rounds() == 12u);
        StaticArray<u8, 16u> ct{};
        StaticArray<u8, 16u> dec{};
        aes.encrypt_block(pt, ct);
        check_eq_str("FIPS-197 AES-192 enc", to_hex(ct.as_ref()).as_ref(),
                     "dda97ca4864cdfe06eaf70a0ec0d7191");
        aes.decrypt_block(ct, dec);
        check_eq_str("FIPS-197 AES-192 dec", to_hex(dec.as_ref()).as_ref(),
                     "00112233445566778899aabbccddeeff");
    }
    {
        const Array<u8> k256 = hex_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        Aes aes;
        check_true("AES-256 init", aes.init(k256.as_ref()).is_ok() && aes.rounds() == 14u);
        StaticArray<u8, 16u> ct{};
        StaticArray<u8, 16u> dec{};
        aes.encrypt_block(pt, ct);
        check_eq_str("FIPS-197 AES-256 enc", to_hex(ct.as_ref()).as_ref(),
                     "8ea2b7ca516745bfeafc49904b496089");
        aes.decrypt_block(ct, dec);
        check_eq_str("FIPS-197 AES-256 dec", to_hex(dec.as_ref()).as_ref(),
                     "00112233445566778899aabbccddeeff");
    }

    // Invalid key length rejected
    {
        const Array<u8> badk = hex_bytes("0001020304050607");
        Aes aes;
        check_true("AES bad key len", aes.init(badk.as_ref()).code == ErrorCode::InvalidArgument && !aes.valid());
    }

    // NIST SP 800-38A F.2.1 CBC-AES128.Encrypt & F.5.1 CTR-AES128.Encrypt
    {
        const Array<u8> key = hex_bytes("2b7e151628aed2a6abf7158809cf4f3c");
        const StaticArray<u8, 16u> iv = hex_fixed<16u>("000102030405060708090a0b0c0d0e0f");
        const Array<u8> msg = hex_bytes(
            "6bc1bee22e409f96e93d7e117393172a"
            "ae2d8a571e03ac9c9eb76fac45af8e51"
            "30c81c46a35ce411e5fbc1191a0a52ef"
            "f69f2445df4f9b17ad2b417be66c3710");
        const StringRef expected_cbc =
            "7649abac8119b246cee98e9b12e9197d"
            "5086cb9b507219ee95db113a917678b2"
            "73bed6b8e3c1743b7116e69e22229516"
            "3ff1caa1681fac09120eca307586e1a7";

        Array<u8> ct(msg.size(), u8{0u});
        Array<u8> dec(msg.size(), u8{0u});
        check_true("CBC-128 raw enc ok", aes_cbc_encrypt_blocks(key.as_ref(), iv, msg.as_ref(), ct.as_mut_ref()).is_ok());
        check_eq_str("NIST CBC-128 enc", to_hex(ct.as_ref()).as_ref(), expected_cbc);
        check_true("CBC-128 raw dec ok", aes_cbc_decrypt_blocks(key.as_ref(), iv, ct.as_ref(), dec.as_mut_ref()).is_ok());
        check_true("NIST CBC-128 dec", ct_equal(dec.as_ref(), msg.as_ref()));

        // PKCS#7 round-trip: empty, partial, exact block
        const usize lengths[4] = {0u, 1u, 15u, 16u};
        for (usize idx = 0u; idx < 4u; ++idx) {
            const ByteRef slice(msg.data(), lengths[idx]);
            auto padded_ct = aes_cbc_encrypt(key.as_ref(), iv, slice);
            check_true("CBC PKCS#7 enc ok", padded_ct.is_ok());
            if (padded_ct.is_ok()) {
                auto unpadded = aes_cbc_decrypt(key.as_ref(), iv, padded_ct.value().as_ref());
                check_true("CBC PKCS#7 dec ok", unpadded.is_ok() && ct_equal(unpadded.value().as_ref(), slice));
                // Tamper last ciphertext byte -> padding check must fail
                Array<u8> bad = padded_ct.value().clone();
                bad[bad.size() - 1u] ^= 0x01u;
                check_true("CBC PKCS#7 bad pad",
                           aes_cbc_decrypt(key.as_ref(), iv, bad.as_ref()).error().code == ErrorCode::VerificationFailed);
            }
        }

        // NIST SP 800-38A F.5.1 CTR-AES128
        const StaticArray<u8, 16u> ctr_iv = hex_fixed<16u>("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        const StringRef expected_ctr =
            "874d6191b620e3261bef6864990db6ce"
            "9806f66b7970fdff8617187bb9fffdff"
            "5ae4df3edbd5d35e5b4f09020db03eab"
            "1e031dda2fbe03d1792170a0f3009cee";
        Array<u8> ctr_out(msg.size(), u8{0u});
        check_true("CTR-128 enc ok", aes_ctr_xor(key.as_ref(), ctr_iv, msg.as_ref(), ctr_out.as_mut_ref()).is_ok());
        check_eq_str("NIST CTR-128 enc", to_hex(ctr_out.as_ref()).as_ref(), expected_ctr);
        // In-place decrypt
        check_true("CTR-128 dec in-place", aes_ctr_xor(key.as_ref(), ctr_iv, ctr_out.as_ref(), ctr_out.as_mut_ref()).is_ok());
        check_true("NIST CTR-128 dec", ct_equal(ctr_out.as_ref(), msg.as_ref()));
    }
}

void test_aes_gcm_nist() {
    auto check_gcm = [](StringRef label, StringRef key_hex, StringRef iv_hex,
                        StringRef aad_hex, StringRef pt_hex,
                        StringRef exp_ct_hex, StringRef exp_tag_hex) {
        const Array<u8> key = hex_bytes(key_hex);
        const Array<u8> iv = hex_bytes(iv_hex);
        const Array<u8> aad = hex_bytes(aad_hex);
        const Array<u8> pt = hex_bytes(pt_hex);
        Array<u8> ct(pt.size(), u8{0u});
        StaticArray<u8, 16u> tag{};

        check_true(label, aes_gcm_encrypt(key.as_ref(), iv.as_ref(), aad.as_ref(),
                                          pt.as_ref(), ct.as_mut_ref(), tag).is_ok());
        check_eq_str(label, to_hex(ct.as_ref()).as_ref(), exp_ct_hex);
        check_eq_str(label, to_hex(tag.as_ref()).as_ref(), exp_tag_hex);

        Array<u8> dec(pt.size(), u8{0xAAu});
        check_true(label, aes_gcm_decrypt(key.as_ref(), iv.as_ref(), aad.as_ref(),
                                          ct.as_ref(), tag, dec.as_mut_ref()).is_ok());
        check_true(label, ct_equal(dec.as_ref(), pt.as_ref()));

        // Tampered tag must fail and zero `dec`
        StaticArray<u8, 16u> bad_tag = tag;
        bad_tag[15] ^= 1u;
        for (usize i = 0u; i < dec.size(); ++i) dec[i] = 0x55u;
        check_true("GCM bad tag rejected",
                   aes_gcm_decrypt(key.as_ref(), iv.as_ref(), aad.as_ref(),
                                   ct.as_ref(), bad_tag, dec.as_mut_ref()).code == ErrorCode::VerificationFailed);
        bool all_zero = true;
        for (usize i = 0u; i < dec.size(); ++i) {
            if (dec[i] != 0u) all_zero = false;
        }
        check_true("GCM bad tag zeroes plaintext", all_zero);
    };

    // NIST GCM Test Case 1 (AES-128, empty PT, empty AAD)
    check_gcm("GCM TC1",
              "00000000000000000000000000000000",
              "000000000000000000000000",
              "", "", "",
              "58e2fccefa7e3061367f1d57a4e7455a");

    // NIST GCM Test Case 2 (AES-128, 16-byte zero PT, empty AAD)
    check_gcm("GCM TC2",
              "00000000000000000000000000000000",
              "000000000000000000000000",
              "",
              "00000000000000000000000000000000",
              "0388dace60b6a392f328c2b971b2fe78",
              "ab6e47d42cec13bdf53a67b21257bddf");

    // NIST GCM Test Case 4 (AES-128, 60-byte PT, 20-byte AAD, 12-byte IV)
    check_gcm("GCM TC4",
              "feffe9928665731c6d6a8f9467308308",
              "cafebabefacedbaddecaf888",
              "feedfacedeadbeeffeedfacedeadbeefabaddad2",
              "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
              "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
              "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
              "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
              "5bc94fbc3221a5db94fae95ae7121a47");

    // NIST GCM Test Case 5 (AES-128, 8-byte non-default IV -> GHASH J0 path)
    check_gcm("GCM TC5",
              "feffe9928665731c6d6a8f9467308308",
              "cafebabefacedbad",
              "feedfacedeadbeeffeedfacedeadbeefabaddad2",
              "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
              "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
              "61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c7423"
              "73806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f4598",
              "3612d2e79e3b0785561be14aaca2fccb");

    // NIST GCM Test Case 6 (AES-128, 60-byte non-default IV)
    check_gcm("GCM TC6",
              "feffe9928665731c6d6a8f9467308308",
              "9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728"
              "c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b",
              "feedfacedeadbeeffeedfacedeadbeefabaddad2",
              "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
              "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
              "8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca7"
              "01e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5",
              "619cc5aefffe0bfa462af43c1699d050");

    // NIST GCM Test Case 10 (AES-192, 60-byte PT, 20-byte AAD, 12-byte IV)
    check_gcm("GCM TC10",
              "feffe9928665731c6d6a8f9467308308feffe9928665731c",
              "cafebabefacedbaddecaf888",
              "feedfacedeadbeeffeedfacedeadbeefabaddad2",
              "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
              "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
              "3980ca0b3c00e841eb06fac4872a2757859e1ceaa6efd984628593b40ca1e19c"
              "7d773d00c144c525ac619d18c84a3f4718e2448b2fe324d9ccda2710",
              "2519498e80f1478f37ba55bd6d27618c");

    // NIST GCM Test Case 16 (AES-256, 60-byte PT, 20-byte AAD, 12-byte IV)
    check_gcm("GCM TC16",
              "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
              "cafebabefacedbaddecaf888",
              "feedfacedeadbeeffeedfacedeadbeefabaddad2",
              "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
              "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
              "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
              "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
              "76fc6ece0f4e1768cddf8853bb2d551b");
}

void test_chacha20_poly1305_rfc8439() {
    // RFC 8439 §2.3.2 ChaCha20 block
    {
        const StaticArray<u8, 32u> key = hex_fixed<32u>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        const StaticArray<u8, 12u> nonce = hex_fixed<12u>("000000090000004a00000000");
        const StaticArray<u8, 64u> blk = chacha20_block(key, 1u, nonce);
        check_eq_str("RFC8439 ChaCha20 block",
                     to_hex(blk.as_ref()).as_ref(),
                     "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
                     "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e");
    }

    // RFC 8439 §2.4.2 ChaCha20 encryption
    {
        const StaticArray<u8, 32u> key = hex_fixed<32u>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        const StaticArray<u8, 12u> nonce = hex_fixed<12u>("000000000000004a00000000");
        const StringRef msg =
            "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        const ByteRef pt(reinterpret_cast<const u8*>(msg.data()), msg.size());
        Array<u8> ct(pt.size(), u8{0u});
        check_true("RFC8439 ChaCha20 xor", chacha20_xor(key, 1u, nonce, pt, ct.as_mut_ref()).is_ok());
        check_eq_str("RFC8439 ChaCha20 ct", to_hex(ct.as_ref()).as_ref(),
                     "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
                     "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
                     "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
                     "5af90bbf74a35be6b40b8eedf2785e42874d");
    }

    // RFC 8439 §2.5.2 Poly1305
    {
        const StaticArray<u8, 32u> key = hex_fixed<32u>("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        const StringRef msg = "Cryptographic Forum Research Group";
        const ByteRef bytes(reinterpret_cast<const u8*>(msg.data()), msg.size());
        const auto tag = Poly1305::mac(key, bytes);
        check_eq_str("RFC8439 Poly1305", to_hex(tag.as_ref()).as_ref(),
                     "a8061dc1305136c6c22b8baf0c0127a9");
        check_true("Poly1305 verify ok", Poly1305::verify(key, bytes, tag).is_ok());
        Poly1305 p1(key);
        p1.update(bytes.slice(0u, 10u));
        Poly1305 p2 = keel::move(p1);
        p2.update(bytes.slice(10u));
        check_true("Poly1305 move ok", p2.finalize() == tag);
    }

    // RFC 8439 §2.8.2 ChaCha20-Poly1305 AEAD
    {
        const StaticArray<u8, 32u> key = hex_fixed<32u>("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        const StaticArray<u8, 12u> nonce = hex_fixed<12u>("070000004041424344454647");
        const Array<u8> aad = hex_bytes("50515253c0c1c2c3c4c5c6c7");
        const StringRef msg =
            "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        const ByteRef pt(reinterpret_cast<const u8*>(msg.data()), msg.size());
        Array<u8> ct(pt.size(), u8{0u});
        StaticArray<u8, 16u> tag{};

        check_true("RFC8439 AEAD enc",
                   chacha20_poly1305_encrypt(key, nonce, aad.as_ref(),
                                             pt, ct.as_mut_ref(), tag).is_ok());
        check_eq_str("RFC8439 AEAD ct", to_hex(ct.as_ref()).as_ref(),
                     "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
                     "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
                     "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
                     "3ff4def08e4b7a9de576d26586cec64b6116");
        check_eq_str("RFC8439 AEAD tag", to_hex(tag.as_ref()).as_ref(),
                     "1ae10b594f09e26a7e902ecbd0600691");

        Array<u8> dec(pt.size(), u8{0xAAu});
        check_true("RFC8439 AEAD dec",
                   chacha20_poly1305_decrypt(key, nonce, aad.as_ref(),
                                             ct.as_ref(), tag, dec.as_mut_ref()).is_ok());
        check_true("RFC8439 AEAD pt match", ct_equal(dec.as_ref(), pt));

        // Tamper AAD -> decrypt must fail and wipe dec
        Array<u8> bad_aad = aad.clone();
        bad_aad[0] ^= 1u;
        check_true("RFC8439 AEAD bad AAD",
                   chacha20_poly1305_decrypt(key, nonce, bad_aad.as_ref(),
                                             ct.as_ref(), tag, dec.as_mut_ref()).code == ErrorCode::VerificationFailed);
        bool wiped = true;
        for (usize i = 0u; i < dec.size(); ++i) {
            if (dec[i] != 0u) wiped = false;
        }
        check_true("RFC8439 AEAD wipe on fail", wiped);
    }

    // draft-irtf-cfrg-xchacha §2.2.1 HChaCha20 & §A.3.1 XChaCha20-Poly1305
    {
        const StaticArray<u8, 32u> key = hex_fixed<32u>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        const StaticArray<u8, 16u> nonce16 = hex_fixed<16u>("000000090000004a0000000031415927");
        const StaticArray<u8, 32u> subkey = hchacha20(key, nonce16);
        check_eq_str("HChaCha20 subkey", to_hex(subkey.as_ref()).as_ref(),
                     "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc");
    }
    {
        const StaticArray<u8, 32u> key = hex_fixed<32u>("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        const StaticArray<u8, 24u> nonce24 = hex_fixed<24u>("404142434445464748494a4b4c4d4e4f5051525354555657");
        const Array<u8> aad = hex_bytes("50515253c0c1c2c3c4c5c6c7");
        const StringRef msg =
            "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        const ByteRef pt(reinterpret_cast<const u8*>(msg.data()), msg.size());
        Array<u8> ct(pt.size(), u8{0u});
        StaticArray<u8, 16u> tag{};

        check_true("XChaCha20-Poly1305 enc",
                   xchacha20_poly1305_encrypt(key, nonce24, aad.as_ref(),
                                              pt, ct.as_mut_ref(), tag).is_ok());
        check_eq_str("XChaCha20-Poly1305 ct", to_hex(ct.as_ref()).as_ref(),
                     "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
                     "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
                     "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
                     "21f9664c97637da9768812f615c68b13b52e");
        check_eq_str("XChaCha20-Poly1305 tag", to_hex(tag.as_ref()).as_ref(),
                     "c0875924c1c7987947deafd8780acf49");

        Array<u8> dec(pt.size(), u8{0u});
        check_true("XChaCha20-Poly1305 dec",
                   xchacha20_poly1305_decrypt(key, nonce24, aad.as_ref(),
                                              ct.as_ref(), tag, dec.as_mut_ref()).is_ok());
        check_true("XChaCha20-Poly1305 pt match", ct_equal(dec.as_ref(), pt));
    }
}

void test_x25519_rfc7748() {
    // RFC 7748 §5.2 Test Vector 1
    {
        const StaticArray<u8, 32u> s = hex_fixed<32u>("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        const StaticArray<u8, 32u> u = hex_fixed<32u>("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        auto out = x25519(s, u);
        check_true("RFC7748 TV1 ok", out.is_ok());
        check_eq_str("RFC7748 TV1", to_hex(out.value().as_ref()).as_ref(),
                     "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    }

    // RFC 7748 §5.2 Test Vector 2
    {
        const StaticArray<u8, 32u> s = hex_fixed<32u>("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        const StaticArray<u8, 32u> u = hex_fixed<32u>("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        auto out = x25519(s, u);
        check_true("RFC7748 TV2 ok", out.is_ok());
        check_eq_str("RFC7748 TV2", to_hex(out.value().as_ref()).as_ref(),
                     "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
    }

    // RFC 7748 §5.2 iterated test (1 and 1,000 iterations starting at k = u = 9)
    {
        StaticArray<u8, 32u> k{};
        StaticArray<u8, 32u> u{};
        k[0] = 9u;
        u[0] = 9u;
        StaticArray<u8, 32u> next{};
        for (usize it = 1u; it <= 1000u; ++it) {
            check_true("RFC7748 iter", x25519(k, u, next).is_ok());
            u = k;
            k = next;
            if (it == 1u) {
                check_eq_str("RFC7748 iter 1", to_hex(k.as_ref()).as_ref(),
                             "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079");
            }
        }
        check_eq_str("RFC7748 iter 1000", to_hex(k.as_ref()).as_ref(),
                     "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
    }

    // RFC 7748 §6.1 Diffie-Hellman key exchange (Alice & Bob)
    {
        const StaticArray<u8, 32u> a_priv = hex_fixed<32u>("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        const StaticArray<u8, 32u> b_priv = hex_fixed<32u>("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        const StaticArray<u8, 32u> a_pub = x25519_public_key(a_priv);
        const StaticArray<u8, 32u> b_pub = x25519_public_key(b_priv);
        check_eq_str("RFC7748 Alice pub", to_hex(a_pub.as_ref()).as_ref(),
                     "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        check_eq_str("RFC7748 Bob pub", to_hex(b_pub.as_ref()).as_ref(),
                     "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");

        auto ss_a = x25519(a_priv, b_pub);
        auto ss_b = x25519(b_priv, a_pub);
        check_true("RFC7748 DH A", ss_a.is_ok());
        check_true("RFC7748 DH B", ss_b.is_ok());
        check_eq_str("RFC7748 shared A", to_hex(ss_a.value().as_ref()).as_ref(),
                     "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        check_true("RFC7748 shared A==B", ct_equal(ss_a.value().as_ref(), ss_b.value().as_ref()));

        // Low-order all-zero peer public key must return VerificationFailed.
        StaticArray<u8, 32u> zero_peer{};
        StaticArray<u8, 32u> bad_ss{};
        check_true("RFC7748 low-order rejected",
                   x25519(a_priv, zero_peer, bad_ss).code == ErrorCode::VerificationFailed);
    }
}

void test_ed25519_rfc8032() {
    auto check_tv = [](StringRef label, StringRef seed_hex, StringRef exp_pub_hex,
                       StringRef msg_hex, StringRef exp_sig_hex) {
        const StaticArray<u8, 32u> seed = hex_fixed<32u>(seed_hex);
        const Array<u8> msg = hex_bytes(msg_hex);

        const StaticArray<u8, 32u> pub = ed25519_public_key(seed);
        check_eq_str(label, to_hex(pub.as_ref()).as_ref(), exp_pub_hex);

        const StaticArray<u8, 64u> sig = ed25519_sign(seed, msg.as_ref());
        check_eq_str(label, to_hex(sig.as_ref()).as_ref(), exp_sig_hex);
        check_true(label, ed25519_verify(pub, msg.as_ref(), sig).is_ok());

        // Flip 1 bit in signature -> verify must fail
        StaticArray<u8, 64u> bad_sig = sig;
        bad_sig[63] ^= 1u;
        check_true("Ed25519 bad sig",
                   ed25519_verify(pub, msg.as_ref(), bad_sig).code == ErrorCode::VerificationFailed);

        // Flip 1 bit in public key -> verify must fail
        StaticArray<u8, 32u> bad_pub = pub;
        bad_pub[0] ^= 1u;
        check_true("Ed25519 bad pub",
                   ed25519_verify(bad_pub, msg.as_ref(), sig).code == ErrorCode::VerificationFailed);
    };

    // RFC 8032 §7.1 TEST 1 (empty message)
    check_tv("RFC8032 TV1",
             "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
             "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
             "",
             "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
             "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");

    // RFC 8032 §7.1 TEST 2 (1-byte message 0x72)
    check_tv("RFC8032 TV2",
             "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
             "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
             "72",
             "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
             "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");

    // RFC 8032 §7.1 TEST 3 (2-byte message 0xaf82)
    check_tv("RFC8032 TV3",
             "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
             "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
             "af82",
             "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
             "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");

    // Malleability check: S + L must be rejected even though (S+L)B == SB
    {
        const StaticArray<u8, 32u> pub = hex_fixed<32u>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        StaticArray<u8, 64u> sig = hex_fixed<64u>(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
        const u8 order_l[32] = {
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
            0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
        };
        u32 carry = 0u;
        for (usize i = 0u; i < 32u; ++i) {
            const u32 sum = as<u32>(sig[32u + i]) + as<u32>(order_l[i]) + carry;
            sig[32u + i] = as<u8>(sum & 0xffu);
            carry = sum >> 8u;
        }
        check_true("Ed25519 non-canonical S>=L rejected",
                   ed25519_verify(pub, ByteRef(), sig).code == ErrorCode::VerificationFailed);
    }

    // Wycheproof adversarial checks:
    // 1. Non-canonical y >= p in public key or R (p = 2^255 - 19 -> 0xedff...7f)
    {
        StaticArray<u8, 32u> noncanon_pub{};
        noncanon_pub.fill(0xFFu);
        noncanon_pub[0] = 0xEDu;
        noncanon_pub[31] = 0x7Fu; // y == p
        StaticArray<u8, 64u> dummy_sig{};
        check_true("Ed25519 non-canonical y==p pub rejected",
                   ed25519_verify(noncanon_pub, ByteRef(), dummy_sig).code == ErrorCode::VerificationFailed);
    }
    // 2. X25519 all 7 known low-order points (RFC 7748 / Wycheproof) must return VerificationFailed
    {
        const StringRef low_order[7] = {
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
        };
        const StaticArray<u8, 32u> sk = hex_fixed<32u>("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        for (usize i = 0u; i < 7u; ++i) {
            const StaticArray<u8, 32u> pt = hex_fixed<32u>(low_order[i]);
            StaticArray<u8, 32u> ss{};
            check_true("X25519 low-order point rejected",
                       x25519(sk, pt, ss).code == ErrorCode::VerificationFailed);
        }
    }
}

void test_sha3_and_shake_fips202() {
    // FIPS 202 official vectors: empty & "abc"
    check_eq_str("SHA3-224 empty", to_hex(sha3_224(StringRef("")).as_ref()).as_ref(),
                 "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7");
    check_eq_str("SHA3-256 empty", to_hex(sha3_256(StringRef("")).as_ref()).as_ref(),
                 "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
    check_eq_str("SHA3-384 empty", to_hex(sha3_384(StringRef("")).as_ref()).as_ref(),
                 "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004");
    check_eq_str("SHA3-512 empty", to_hex(sha3_512(StringRef("")).as_ref()).as_ref(),
                 "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
                 "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26");
    check_eq_str("SHA3-256 abc", to_hex(sha3_256(StringRef("abc")).as_ref()).as_ref(),
                 "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");

    // Polymorphic Digest & HMAC with SHA3-256
    auto d = Digest::create("SHA3-256");
    check_true("Digest::create SHA3-256", d.is_ok() && d.value().algorithm() == DigestAlgorithm::Sha3_256);
    if (d.is_ok()) {
        d.value().update(StringRef("abc"));
        check_eq_str("Digest SHA3-256 abc", to_hex(d.value().finalize().as_ref()).as_ref(),
                     "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    }

    // SHAKE128 / SHAKE256 incremental squeeze vs one-shot
    const Array<u8> sk128 = shake128(ByteRef(), 32u);
    check_eq_str("SHAKE128 empty 32B", to_hex(sk128.as_ref()).as_ref(),
                 "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
    const Array<u8> sk256 = shake256(ByteRef(), 32u);
    check_eq_str("SHAKE256 empty 32B", to_hex(sk256.as_ref()).as_ref(),
                 "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
    Shake256 inc;
    u8 p1[13] = {};
    u8 p2[19] = {};
    inc.squeeze(MutByteRef(p1, 13u));
    inc.squeeze(MutByteRef(p2, 19u));
    u8 joined[32] = {};
    mem_copy(joined, p1, 13u);
    mem_copy(joined + 13u, p2, 19u);
    check_true("SHAKE256 incremental squeeze", ct_equal(ByteRef(joined, 32u), sk256.as_ref()));

    // Streaming chunk-by-chunk equivalence across rate boundaries (168 / 136 / 104 / 72 bytes)
    Array<u8> msg(401u, u8{0u});
    for (usize i = 0u; i < msg.size(); ++i) msg[i] = as<u8>((i * 37u + 13u) & 0xFFu);
    Sha3_256 s256;
    for (usize i = 0u; i < msg.size(); i += 7u) {
        const usize n = (msg.size() - i < 7u) ? (msg.size() - i) : 7u;
        s256.update(msg.as_ref().slice(i, n));
    }
    check_true("SHA3-256 streaming==oneshot", ct_equal(s256.finalize().as_ref(), sha3_256(msg.as_ref()).as_ref()));
    Shake128 sk128_stream;
    for (usize i = 0u; i < msg.size(); ++i) sk128_stream.update(msg.as_ref().slice(i, 1u));
    Array<u8> sk128_out(211u, u8{0u});
    sk128_stream.squeeze(sk128_out.as_mut_ref().slice(0u, 73u));
    sk128_stream.squeeze(sk128_out.as_mut_ref().slice(73u, 138u));
    check_true("SHAKE128 streaming==oneshot", ct_equal(sk128_out.as_ref(), shake128(msg.as_ref(), 211u).as_ref()));
}

void test_blake_family() {
    // RFC 7693 Appendix A (BLAKE2b-512 "abc") & Appendix B (BLAKE2s-256 "abc")
    const StringRef abc = "abc";
    const ByteRef abc_b(reinterpret_cast<const u8*>(abc.data()), abc.size());
    check_eq_str("BLAKE2b-512 abc", to_hex(blake2b_512(abc).as_ref()).as_ref(),
                 "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
                 "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");
    check_eq_str("BLAKE2s-256 abc", to_hex(blake2s_256(abc).as_ref()).as_ref(),
                 "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
    keel::unused(abc_b);

    // BLAKE3 official test vectors (input = 0,1,2,... mod 251)
    auto make_b3_input = [](usize len) {
        Array<u8> a(len, u8{0u});
        for (usize i = 0u; i < len; ++i) a[i] = as<u8>(i % 251u);
        return a;
    };
    const Array<u8> b3_0 = make_b3_input(0u);
    check_eq_str("BLAKE3 len=0", to_hex(blake3(b3_0.as_ref()).as_ref()).as_ref(),
                 "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");

    const Array<u8> b3_1 = make_b3_input(1u);
    check_eq_str("BLAKE3 len=1", to_hex(blake3(b3_1.as_ref()).as_ref()).as_ref(),
                 "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213");

    const Array<u8> b3_1024 = make_b3_input(1024u);
    check_eq_str("BLAKE3 len=1024", to_hex(blake3(b3_1024.as_ref()).as_ref()).as_ref(),
                 "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7");

    const Array<u8> b3_1025 = make_b3_input(1025u);
    check_eq_str("BLAKE3 len=1025", to_hex(blake3(b3_1025.as_ref()).as_ref()).as_ref(),
                 "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444");

    // Multi-chunk subtree boundaries (len=2049 = 3 chunks, len=4097 = 5 chunks) + streaming + XOF seek
    const Array<u8> b3_2049 = make_b3_input(2049u);
    check_eq_str("BLAKE3 len=2049", to_hex(blake3(b3_2049.as_ref()).as_ref()).as_ref(),
                 "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030");
    const Array<u8> b3_4097 = make_b3_input(4097u);
    check_eq_str("BLAKE3 len=4097", to_hex(blake3(b3_4097.as_ref()).as_ref()).as_ref(),
                 "9b4052b38f1c5fc8b1f9ff7ac7b27cd242487b3d890d15c96a1c25b8aa0fb995");
    Blake3 stream_b3;
    for (usize i = 0u; i < b3_2049.size(); ++i) stream_b3.update(b3_2049.as_ref().slice(i, 1u));
    check_true("BLAKE3 streaming==oneshot", ct_equal(stream_b3.finalize().as_ref(), blake3(b3_2049.as_ref()).as_ref()));
    const Array<u8> xof_full = stream_b3.finalize_xof(131u, 0u);
    const Array<u8> xof_tail = stream_b3.finalize_xof(67u, 64u);
    check_true("BLAKE3 XOF seek=64", ct_equal(xof_full.as_ref().slice(64u, 67u), xof_tail.as_ref()));

    // BLAKE3 official keyed_hash & derive_key vectors (input len=0)
    const StringRef b3_key_str = "whats the Elvish word for friend";
    StaticArray<u8, 32u> b3_key{};
    mem_copy(b3_key.data(), b3_key_str.data(), 32u);
    check_eq_str("BLAKE3 keyed len=0",
                 to_hex(Blake3::keyed_hash(b3_key, b3_0.as_ref()).as_ref()).as_ref(),
                 "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26");
    const auto b3_dk = Blake3::derive("BLAKE3 2019-12-27 16:29:52 test vectors context", b3_0.as_ref(), 32u);
    check_eq_str("BLAKE3 derive_key len=0", to_hex(b3_dk.as_ref()).as_ref(),
                 "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d");

    // BLAKE2b / BLAKE2s streaming equivalence across block boundaries + invalid init safety
    Array<u8> b2_msg(305u, u8{0u});
    for (usize i = 0u; i < b2_msg.size(); ++i) b2_msg[i] = as<u8>((i * 29u + 7u) & 0xFFu);
    const Array<u8> b2_key(19u, u8{0x5Au});
    auto b2b_s = Blake2b::create(48u, b2_key.as_ref());
    check_true("BLAKE2b create ok", b2b_s.is_ok());
    for (usize i = 0u; i < b2_msg.size(); i += 11u) {
        const usize n = (b2_msg.size() - i < 11u) ? (b2_msg.size() - i) : 11u;
        b2b_s.value().update(b2_msg.as_ref().slice(i, n));
    }
    auto b2b_fin = b2b_s.value().finalize();
    auto b2b_one = Blake2b::hash(b2_msg.as_ref(), 48u, b2_key.as_ref());
    check_true("BLAKE2b keyed streaming==oneshot",
               b2b_fin.is_ok() && b2b_one.is_ok() &&
               ct_equal(b2b_fin.value().as_ref(), b2b_one.value().as_ref()));

    auto b2s_s = Blake2s::create(20u, b2_key.as_ref());
    check_true("BLAKE2s create ok", b2s_s.is_ok());
    for (usize i = 0u; i < b2_msg.size(); i += 5u) {
        const usize n = (b2_msg.size() - i < 5u) ? (b2_msg.size() - i) : 5u;
        b2s_s.value().update(b2_msg.as_ref().slice(i, n));
    }
    auto b2s_fin = b2s_s.value().finalize();
    auto b2s_one = Blake2s::hash(b2_msg.as_ref(), 20u, b2_key.as_ref());
    check_true("BLAKE2s keyed streaming==oneshot",
               b2s_fin.is_ok() && b2s_one.is_ok() &&
               ct_equal(b2s_fin.value().as_ref(), b2s_one.value().as_ref()));

    check_true("BLAKE2b invalid create rejected",
               Blake2b::create(0u).error().code == ErrorCode::InvalidArgument);
    check_true("BLAKE2s invalid create rejected",
               Blake2s::create(33u).error().code == ErrorCode::InvalidArgument);
}

void test_argon2_rfc9106() {
    // RFC 9106 §5.1 (Argon2d), §5.2 (Argon2i), §5.3 (Argon2id):
    // p=4, T=32, m=32 KiB, t=3, P=32x0x01, S=16x0x02, K=8x0x03, X=12x0x04
    Array<u8> pw(32u, u8{0x01u});
    Array<u8> salt(16u, u8{0x02u});
    Array<u8> secret(8u, u8{0x03u});
    Array<u8> ad(12u, u8{0x04u});

    Argon2Params params{
        .type = Argon2Type::Argon2d,
        .memory_kib = 32u,
        .iterations = 3u,
        .parallelism = 4u,
        .tag_len = 32u,
    };

    auto td = argon2(pw.as_ref(), salt.as_ref(), secret.as_ref(), ad.as_ref(), params);
    check_true("RFC9106 Argon2d ok", td.is_ok());
    if (td.is_ok()) {
        check_eq_str("RFC9106 Argon2d", to_hex(td.value().as_ref()).as_ref(),
                     "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb");
    }

    params.type = Argon2Type::Argon2i;
    auto ti = argon2(pw.as_ref(), salt.as_ref(), secret.as_ref(), ad.as_ref(), params);
    check_true("RFC9106 Argon2i ok", ti.is_ok());
    if (ti.is_ok()) {
        check_eq_str("RFC9106 Argon2i", to_hex(ti.value().as_ref()).as_ref(),
                     "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8");
    }

    params.type = Argon2Type::Argon2id;
    auto tid = argon2(pw.as_ref(), salt.as_ref(), secret.as_ref(), ad.as_ref(), params);
    check_true("RFC9106 Argon2id ok", tid.is_ok());
    if (tid.is_ok()) {
        check_eq_str("RFC9106 Argon2id", to_hex(tid.value().as_ref()).as_ref(),
                     "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
    }

    // Invalid params rejected (incl. u32 overflow guard on 8 * parallelism)
    Argon2Params bad = params;
    bad.memory_kib = 4u;
    check_true("Argon2 bad memory rejected",
               argon2(pw.as_ref(), salt.as_ref(), bad).error().code == ErrorCode::InvalidArgument);
    bad = params;
    bad.parallelism = 0x20000000u;
    check_true("Argon2 overflow parallelism rejected",
               argon2(pw.as_ref(), salt.as_ref(), bad).error().code == ErrorCode::InvalidArgument);
    bad = params;
    bad.tag_len = 3u;
    check_true("Argon2 short tag rejected",
               argon2(pw.as_ref(), salt.as_ref(), bad).error().code == ErrorCode::InvalidArgument);
    bad = params;
    bad.iterations = 0u;
    check_true("Argon2 zero iterations rejected",
               argon2(pw.as_ref(), salt.as_ref(), bad).error().code == ErrorCode::InvalidArgument);
}

void test_random_and_boxes() {
    // 1. OS CSPRNG sanity (two 32-byte draws must not be equal or all-zero)
    StaticArray<u8, 32u> r1{};
    StaticArray<u8, 32u> r2{};
    check_true("random_bytes 1", random_bytes(r1.as_mut_ref()).is_ok());
    check_true("random_bytes 2", random_bytes(r2.as_mut_ref()).is_ok());
    check_true("random_bytes distinct", !ct_equal(r1.as_ref(), r2.as_ref()));

    // 2. Keypair generation + X25519 / Ed25519 round-trip + move zeroization
    auto alice = generate_x25519_keypair();
    auto bob = generate_x25519_keypair();
    check_true("gen X25519 keypairs", alice.is_ok() && bob.is_ok());
    if (alice.is_ok() && bob.is_ok()) {
        auto ss1 = x25519(alice.value().secret_key, bob.value().public_key);
        auto ss2 = x25519(bob.value().secret_key, alice.value().public_key);
        check_true("X25519 gen DH1", ss1.is_ok());
        check_true("X25519 gen DH2", ss2.is_ok());
        check_true("X25519 gen DH match", ct_equal(ss1.value().as_ref(), ss2.value().as_ref()));
    }

    auto ed = generate_ed25519_keypair();
    check_true("gen Ed25519 keypair", ed.is_ok());
    if (ed.is_ok()) {
        const StringRef msg = "keelcpp crypto verification message";
        const ByteRef m(reinterpret_cast<const u8*>(msg.data()), msg.size());
        const StaticArray<u8, 64u> sig = ed25519_sign(ed.value().seed, m);
        check_true("Ed25519 gen verify", ed25519_verify(ed.value().public_key, m, sig).is_ok());

        Ed25519KeyPair moved_ed = keel::move(ed.value());
        StaticArray<u8, 32u> zeros{};
        check_true("Ed25519KeyPair move zeroes source seed",
                   ct_equal(ed.value().seed.as_ref(), zeros.as_ref()));
        check_true("Ed25519KeyPair moved verify",
                   ed25519_verify(moved_ed.public_key, m, sig).is_ok());
    }

    // 3. SecretBox seal/open + tamper rejection + distinct nonces
    const StringRef pt_s = "Secret payload for keel::crypto::secret_box";
    const StringRef aad_s = "header-context";
    const ByteRef pt(reinterpret_cast<const u8*>(pt_s.data()), pt_s.size());
    const ByteRef aad(reinterpret_cast<const u8*>(aad_s.data()), aad_s.size());
    auto s1 = secret_box_seal(r1, pt, aad);
    auto s2 = secret_box_seal(r1, pt, aad); //-V656
    check_true("SecretBox seal ok", s1.is_ok() && s2.is_ok());
    if (s1.is_ok() && s2.is_ok()) {
        check_true("SecretBox randomized nonce", !ct_equal(s1.value().as_ref(), s2.value().as_ref()));
        auto opened = secret_box_open(r1, s1.value().as_ref(), aad);
        check_true("SecretBox open ok", opened.is_ok() && ct_equal(opened.value().as_ref(), pt));
        check_true("SecretBox wrong key fails",
                   secret_box_open(r2, s1.value().as_ref(), aad).error().code == ErrorCode::VerificationFailed);
        check_true("SecretBox wrong AAD fails",
                   secret_box_open(r1, s1.value().as_ref(), ByteRef()).error().code == ErrorCode::VerificationFailed);
        Array<u8> tampered = s1.value().clone();
        tampered[tampered.size() - 1u] ^= 1u;
        check_true("SecretBox tampered tag fails",
                   secret_box_open(r1, tampered.as_ref(), aad).error().code == ErrorCode::VerificationFailed);
        check_true("SecretBox truncated fails",
                   secret_box_open(r1, tampered.as_ref().slice(0u, 10u), aad).error().code == ErrorCode::InvalidData);
    }

    // 4. SealedBox seal/open + wrong recipient + low-order ephemeral rejection
    if (alice.is_ok() && bob.is_ok()) {
        auto sb = sealed_box_seal(alice.value().public_key, pt, aad);
        check_true("SealedBox seal ok", sb.is_ok());
        if (sb.is_ok()) {
            auto opened = sealed_box_open(alice.value().secret_key, alice.value().public_key,
                                          sb.value().as_ref(), aad);
            check_true("SealedBox open ok", opened.is_ok() && ct_equal(opened.value().as_ref(), pt));
            check_true("SealedBox wrong recipient fails",
                       sealed_box_open(bob.value().secret_key, bob.value().public_key,
                                       sb.value().as_ref(), aad).error().code == ErrorCode::VerificationFailed);
            Array<u8> bad_ephem = sb.value().clone();
            for (usize i = 0u; i < 32u; ++i) bad_ephem[i] = 0u;
            check_true("SealedBox zero ephem fails",
                       sealed_box_open(alice.value().secret_key, alice.value().public_key,
                                       bad_ephem.as_ref(), aad).error().code == ErrorCode::VerificationFailed);
        }
    }
}

Result<Array<u8>> parse_cli_hex(StringRef s) {
    if (s == "-") return Array<u8>{};
    return from_hex(s);
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 4 && StringRef(argv[1]) == "--hash") {
        auto d = Digest::create(StringRef(argv[2]));
        auto msg = parse_cli_hex(StringRef(argv[3]));
        if (!d.is_ok() || !msg.is_ok()) return 2;
        d.value().update(msg.value().as_ref());
        const String line = format("{}\n", to_hex(d.value().finalize().as_ref()));
        stdout_write(line.as_ref());
        return 0;
    }
    if (argc == 5 && StringRef(argv[1]) == "--hmac") {
        auto alg = parse_digest_algorithm(StringRef(argv[2]));
        auto key = parse_cli_hex(StringRef(argv[3]));
        auto msg = parse_cli_hex(StringRef(argv[4]));
        if (!alg.is_ok() || !key.is_ok() || !msg.is_ok()) return 2;
        const String line = format("{}\n", to_hex(Hmac::compute(alg.value(), key.value().as_ref(), msg.value().as_ref()).as_ref()));
        stdout_write(line.as_ref());
        return 0;
    }
    if (argc == 5 && StringRef(argv[1]) == "--aes-cbc-enc") {
        auto key = parse_cli_hex(StringRef(argv[2]));
        auto iv = try_hex_fixed<16u>(StringRef(argv[3]));
        auto pt = parse_cli_hex(StringRef(argv[4]));
        if (!key.is_ok() || !iv.is_ok() || !pt.is_ok()) return 2;
        auto ct = aes_cbc_encrypt(key.value().as_ref(), iv.value(), pt.value().as_ref());
        if (!ct.is_ok()) return 3;
        const String line = format("{}\n", to_hex(ct.value().as_ref()));
        stdout_write(line.as_ref());
        return 0;
    }
    if (argc == 5 && StringRef(argv[1]) == "--aes-ctr") {
        auto key = parse_cli_hex(StringRef(argv[2]));
        auto iv = try_hex_fixed<16u>(StringRef(argv[3]));
        auto in = parse_cli_hex(StringRef(argv[4]));
        if (!key.is_ok() || !iv.is_ok() || !in.is_ok()) return 2;
        Array<u8> out(in.value().size(), u8{0u});
        if (!aes_ctr_xor(key.value().as_ref(), iv.value(), in.value().as_ref(), out.as_mut_ref()).is_ok()) return 3;
        const String line = format("{}\n", to_hex(out.as_ref()));
        stdout_write(line.as_ref());
        return 0;
    }
    if (argc == 6 && StringRef(argv[1]) == "--aes-gcm-enc") {
        auto key = parse_cli_hex(StringRef(argv[2]));
        auto nonce = parse_cli_hex(StringRef(argv[3]));
        auto aad = parse_cli_hex(StringRef(argv[4]));
        auto pt = parse_cli_hex(StringRef(argv[5]));
        if (!key.is_ok() || !nonce.is_ok() || !aad.is_ok() || !pt.is_ok()) return 2;
        Array<u8> ct(pt.value().size(), u8{0u});
        StaticArray<u8, 16u> tag{};
        if (!aes_gcm_encrypt(key.value().as_ref(), nonce.value().as_ref(), aad.value().as_ref(),
                             pt.value().as_ref(), ct.as_mut_ref(), tag).is_ok()) return 3;
        const String line = format("{} {}\n", to_hex(ct.as_ref()), to_hex(tag.as_ref()));
        stdout_write(line.as_ref());
        return 0;
    }
    if (argc == 6 && StringRef(argv[1]) == "--chacha20-poly1305-enc") {
        auto key = try_hex_fixed<32u>(StringRef(argv[2]));
        auto nonce = try_hex_fixed<12u>(StringRef(argv[3]));
        auto aad = parse_cli_hex(StringRef(argv[4]));
        auto pt = parse_cli_hex(StringRef(argv[5]));
        if (!key.is_ok() || !nonce.is_ok() || !aad.is_ok() || !pt.is_ok()) return 2;
        Array<u8> ct(pt.value().size(), u8{0u});
        StaticArray<u8, 16u> tag{};
        if (!chacha20_poly1305_encrypt(key.value(), nonce.value(), aad.value().as_ref(),
                                       pt.value().as_ref(), ct.as_mut_ref(), tag).is_ok()) return 3;
        const String line = format("{} {}\n", to_hex(ct.as_ref()), to_hex(tag.as_ref()));
        stdout_write(line.as_ref());
        return 0;
    }
    if (argc == 4 && StringRef(argv[1]) == "--x25519") {
        auto s = try_hex_fixed<32u>(StringRef(argv[2]));
        auto u = try_hex_fixed<32u>(StringRef(argv[3]));
        if (!s.is_ok() || !u.is_ok()) return 2;
        auto out = x25519(s.value(), u.value());
        if (!out.is_ok()) return 3;
        const String line = format("{}\n", to_hex(out.value().as_ref()));
        stdout_write(line.as_ref());
        return 0;
    }
    if (argc == 3 && StringRef(argv[1]) == "--x25519-pub") {
        auto s = try_hex_fixed<32u>(StringRef(argv[2]));
        if (!s.is_ok()) return 2;
        const StaticArray<u8, 32u> out = x25519_public_key(s.value());
        const String line = format("{}\n", to_hex(out.as_ref()));
        stdout_write(line.as_ref());
        return 0;
    }
    if (argc == 3 && StringRef(argv[1]) == "--ed25519-pub") {
        auto s = try_hex_fixed<32u>(StringRef(argv[2]));
        if (!s.is_ok()) return 2;
        const StaticArray<u8, 32u> out = ed25519_public_key(s.value());
        const String line = format("{}\n", to_hex(out.as_ref()));
        stdout_write(line.as_ref());
        return 0;
    }
    if (argc == 4 && StringRef(argv[1]) == "--ed25519-sign") {
        auto s = try_hex_fixed<32u>(StringRef(argv[2]));
        auto msg = parse_cli_hex(StringRef(argv[3]));
        if (!s.is_ok() || !msg.is_ok()) return 2;
        const StaticArray<u8, 64u> sig = ed25519_sign(s.value(), msg.value().as_ref());
        const String line = format("{}\n", to_hex(sig.as_ref()));
        stdout_write(line.as_ref());
        return 0;
    }
    if (argc == 6 && StringRef(argv[1]) == "--xchacha20-poly1305-enc") {
        auto key = try_hex_fixed<32u>(StringRef(argv[2]));
        auto nonce = try_hex_fixed<24u>(StringRef(argv[3]));
        auto aad = parse_cli_hex(StringRef(argv[4]));
        auto pt = parse_cli_hex(StringRef(argv[5]));
        if (!key.is_ok() || !nonce.is_ok() || !aad.is_ok() || !pt.is_ok()) return 2;
        Array<u8> ct(pt.value().size(), u8{0u});
        StaticArray<u8, 16u> tag{};
        if (!xchacha20_poly1305_encrypt(key.value(), nonce.value(), aad.value().as_ref(),
                                        pt.value().as_ref(), ct.as_mut_ref(), tag).is_ok()) return 3;
        const String line = format("{} {}\n", to_hex(ct.as_ref()), to_hex(tag.as_ref()));
        stdout_write(line.as_ref());
        return 0;
    }
    if (argc == 5 && StringRef(argv[1]) == "--shake") {
        auto bits = parse_u64(StringRef(argv[2]));
        auto out_len = parse_u64(StringRef(argv[3]));
        auto msg = parse_cli_hex(StringRef(argv[4]));
        if (!bits.is_ok() || !out_len.is_ok() || !msg.is_ok()) return 2;
        Array<u8> out = (bits.value() == 128u)
            ? shake128(msg.value().as_ref(), as<usize>(out_len.value()))
            : shake256(msg.value().as_ref(), as<usize>(out_len.value()));
        const String line = format("{}\n", to_hex(out.as_ref()));
        stdout_write(line.as_ref());
        return 0;
    }
    if (argc == 6 && StringRef(argv[1]) == "--blake2") {
        const StringRef variant(argv[2]);
        auto out_len = parse_u64(StringRef(argv[3]));
        auto key = parse_cli_hex(StringRef(argv[4]));
        auto msg = parse_cli_hex(StringRef(argv[5]));
        if (!out_len.is_ok() || !key.is_ok() || !msg.is_ok()) return 2;
        auto out = (variant == "2b")
            ? Blake2b::hash(msg.value().as_ref(), as<usize>(out_len.value()), key.value().as_ref())
            : Blake2s::hash(msg.value().as_ref(), as<usize>(out_len.value()), key.value().as_ref());
        if (!out.is_ok()) return 3;
        const String line = format("{}\n", to_hex(out.value().as_ref()));
        stdout_write(line.as_ref());
        return 0;
    }
    if (argc == 5 && StringRef(argv[1]) == "--blake3") {
        const StringRef mode(argv[2]);
        auto key_or_ctx = parse_cli_hex(StringRef(argv[3]));
        auto msg = parse_cli_hex(StringRef(argv[4]));
        if (!key_or_ctx.is_ok() || !msg.is_ok()) return 2;
        Array<u8> out;
        if (mode == "hash") {
            Blake3 h;
            h.update(msg.value().as_ref());
            out = h.finalize_xof(64u);
        } else if (mode == "keyed" && key_or_ctx.value().size() == 32u) {
            StaticArray<u8, 32u> k{};
            mem_copy(k.data(), key_or_ctx.value().data(), 32u);
            Blake3 h = Blake3::keyed(k);
            h.update(msg.value().as_ref());
            out = h.finalize_xof(64u);
        } else if (mode == "derive") {
            StringRef ctx_s(reinterpret_cast<const char*>(key_or_ctx.value().data()), key_or_ctx.value().size());
            out = Blake3::derive(ctx_s, msg.value().as_ref(), 64u);
        } else {
            return 2;
        }
        const String line = format("{}\n", to_hex(out.as_ref()));
        stdout_write(line.as_ref());
        return 0;
    }
    if ((argc == 10 || argc == 11) && StringRef(argv[1]) == "--argon2") {
        const StringRef variant(argv[2]);
        auto m = parse_u64(StringRef(argv[3]));
        auto t = parse_u64(StringRef(argv[4]));
        auto p = parse_u64(StringRef(argv[5]));
        auto tlen = parse_u64(StringRef(argv[6]));
        auto pw = parse_cli_hex(StringRef(argv[7]));
        auto salt = parse_cli_hex(StringRef(argv[8]));
        auto ad = parse_cli_hex(StringRef(argv[9]));
        Result<Array<u8>> sec = (argc == 11) ? parse_cli_hex(StringRef(argv[10])) : Result<Array<u8>>(Array<u8>{});
        if (!m.is_ok() || !t.is_ok() || !p.is_ok() || !tlen.is_ok() ||
            !pw.is_ok() || !salt.is_ok() || !ad.is_ok() || !sec.is_ok()) return 2;
        Argon2Params ap{};
        ap.type = (variant == "d") ? Argon2Type::Argon2d
                : (variant == "i") ? Argon2Type::Argon2i : Argon2Type::Argon2id;
        ap.memory_kib = as<u32>(m.value());
        ap.iterations = as<u32>(t.value());
        ap.parallelism = as<u32>(p.value());
        ap.tag_len = as<u32>(tlen.value());
        auto tag = argon2(pw.value().as_ref(), salt.value().as_ref(), sec.value().as_ref(), ad.value().as_ref(), ap);
        if (!tag.is_ok()) return 3;
        const String line = format("{}\n", to_hex(tag.value().as_ref()));
        stdout_write(line.as_ref());
        return 0;
    }
    if (argc == 5 && StringRef(argv[1]) == "--ed25519-verify") {
        auto pub = try_hex_fixed<32u>(StringRef(argv[2]));
        auto msg = parse_cli_hex(StringRef(argv[3]));
        auto sig = try_hex_fixed<64u>(StringRef(argv[4]));
        if (!pub.is_ok() || !msg.is_ok() || !sig.is_ok()) return 2;
        const bool ok = ed25519_verify(pub.value(), msg.value().as_ref(), sig.value()).is_ok();
        stdout_write(ok ? "1\n" : "0\n");
        return 0;
    }
    if (argc == 7 && StringRef(argv[1]) == "--hkdf") {
        auto alg = parse_digest_algorithm(StringRef(argv[2]));
        auto salt = parse_cli_hex(StringRef(argv[3]));
        auto ikm = parse_cli_hex(StringRef(argv[4]));
        auto info = parse_cli_hex(StringRef(argv[5]));
        auto out_len = parse_u64(StringRef(argv[6]));
        if (!alg.is_ok() || !salt.is_ok() || !ikm.is_ok() ||
            !info.is_ok() || !out_len.is_ok()) return 2;
        auto okm = hkdf(alg.value(), salt.value().as_ref(), ikm.value().as_ref(),
                        info.value().as_ref(), as<usize>(out_len.value()));
        if (!okm.is_ok()) return 3;
        const String line = format("{}\n", to_hex(okm.value().as_ref()));
        stdout_write(line.as_ref());
        return 0;
    }
    if (argc == 7 && StringRef(argv[1]) == "--pbkdf2") {
        auto alg = parse_digest_algorithm(StringRef(argv[2]));
        auto pw = parse_cli_hex(StringRef(argv[3]));
        auto salt = parse_cli_hex(StringRef(argv[4]));
        auto iters = parse_u64(StringRef(argv[5]));
        auto out_len = parse_u64(StringRef(argv[6]));
        if (!alg.is_ok() || !pw.is_ok() || !salt.is_ok() ||
            !iters.is_ok() || !out_len.is_ok()) return 2;
        auto dk = pbkdf2_hmac(alg.value(), pw.value().as_ref(), salt.value().as_ref(),
                              as<u32>(iters.value()), as<usize>(out_len.value()));
        if (!dk.is_ok()) return 3;
        const String line = format("{}\n", to_hex(dk.value().as_ref()));
        stdout_write(line.as_ref());
        return 0;
    }

    test_ct_and_hex();
    test_md2_rfc1319();
    test_md5_rfc1321();
    test_sha1_fips();
    test_sha2_fips();
    test_sha3_and_shake_fips202();
    test_blake_family();
    test_polymorphic_digest_and_streaming();
    test_hmac_rfc4231();
    test_kdf_rfcs();
    test_argon2_rfc9106();
    test_aes_fips197_and_modes();
    test_aes_gcm_nist();
    test_chacha20_poly1305_rfc8439();
    test_x25519_rfc7748();
    test_ed25519_rfc8032();
    test_random_and_boxes();

    // Hardware AES-GCM & reusable zero-alloc in-place AesGcm tests.
    {
        const String hw_msg = format("AES hw={} GHASH hw={}\n",
                                     aes_hw_accelerated() ? "yes" : "no",
                                     ghash_hw_accelerated() ? "yes" : "no");
        stdout_write(hw_msg.as_ref());

        const auto key = hex_fixed<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        const auto nonce = hex_fixed<12>("a0a1a2a3a4a5a6a7a8a9aaab");
        const StringRef aad_s = "tls13-aad-hdr";
        const ByteRef aad(reinterpret_cast<const u8*>(aad_s.data()), aad_s.size());

        Array<u8> orig(513u, u8{0u});
        for (usize i = 0u; i < orig.size(); ++i) orig[i] = as<u8>((i * 37u + 11u) & 0xFFu);
        Array<u8> work = orig.clone();

        auto gcm_r = AesGcm::create(key.as_ref());
        check_true("AesGcm::create ok", gcm_r.is_ok());
        if (gcm_r.is_ok()) {
            const AesGcm& gcm = gcm_r.value();
            StaticArray<u8, kAesGcmTagSize> tag{};
            // In-place encrypt (plaintext == ciphertext alias).
            check_true("AesGcm in-place enc ok",
                       gcm.encrypt(nonce.as_ref(), aad, work.as_ref(), work.as_mut_ref(), tag).is_ok());
            // Verify tag matches one-shot helper.
            Array<u8> ref_ct(orig.size(), u8{0u});
            StaticArray<u8, kAesGcmTagSize> ref_tag{};
            check_true("aes_gcm_encrypt match ok",
                       aes_gcm_encrypt(key.as_ref(), nonce.as_ref(), aad, orig.as_ref(), ref_ct.as_mut_ref(), ref_tag).is_ok());
            check_true("AesGcm ct match", ct_equal(work.as_ref(), ref_ct.as_ref()));
            check_true("AesGcm tag match", ct_equal(tag.as_ref(), ref_tag.as_ref()));
            // In-place decrypt.
            check_true("AesGcm in-place dec ok",
                       gcm.decrypt(nonce.as_ref(), aad, work.as_ref(), tag, work.as_mut_ref()).is_ok());
            check_true("AesGcm pt match", ct_equal(work.as_ref(), orig.as_ref()));
            // Tampered tag must fail and wipe output.
            tag[0] = as<u8>(tag[0] ^ 0x01u);
            check_true("AesGcm tamper rejected",
                       gcm.decrypt(nonce.as_ref(), aad, ref_ct.as_ref(), tag, work.as_mut_ref()).code == ErrorCode::VerificationFailed);
            check_true("AesGcm wipe on fail", work[0] == 0u && work[100] == 0u);
        }
    }

    // NIST P-256 (secp256r1) ECDH, invalid-curve rejection, and RFC 6979 ECDSA.
    {
        // RFC 5903 / NIST P-256 known-answer base point check via keypair generation + ECDH symmetry.
        auto kp_a_r = generate_p256_keypair();
        auto kp_b_r = generate_p256_keypair();
        check_true("P-256 keygen ok", kp_a_r.is_ok() && kp_b_r.is_ok());
        if (kp_a_r.is_ok() && kp_b_r.is_ok()) {
            const auto& a = kp_a_r.value();
            const auto& b = kp_b_r.value();
            StaticArray<u8, kP256ScalarSize> ss_ab{};
            StaticArray<u8, kP256ScalarSize> ss_ba{};
            check_true("P-256 ECDH a->b ok", p256_ecdh(a.secret_key, b.public_key.as_ref(), ss_ab).is_ok());
            check_true("P-256 ECDH b->a ok", p256_ecdh(b.secret_key, a.public_key.as_ref(), ss_ba).is_ok());
            check_true("P-256 ECDH symmetry", ct_equal(ss_ab.as_ref(), ss_ba.as_ref()));

            // Invalid curve point (corrupt Y) must be rejected.
            auto bad_pub = b.public_key;
            bad_pub[64] = as<u8>(bad_pub[64] ^ 0x01u);
            check_true("P-256 invalid curve rejected",
                       p256_ecdh(a.secret_key, bad_pub.as_ref(), ss_ab).is_err());

            // Deterministic RFC 6979 ECDSA sign + verify.
            const auto msg_hash = sha256(StringRef("keel::net TLS 1.3 P-256 test"));
            StaticArray<u8, kP256SignatureSize> sig1{};
            StaticArray<u8, kP256SignatureSize> sig2{};
            check_true("P-256 sign1 ok", p256_ecdsa_sign(a.secret_key, msg_hash.as_ref(), sig1).is_ok());
            check_true("P-256 sign2 ok", p256_ecdsa_sign(a.secret_key, msg_hash.as_ref(), sig2).is_ok());
            check_true("P-256 RFC6979 deterministic", ct_equal(sig1.as_ref(), sig2.as_ref()));
            check_true("P-256 verify ok", p256_ecdsa_verify(a.public_key.as_ref(), msg_hash.as_ref(), sig1).is_ok());
            check_true("P-256 verify wrong key fails", p256_ecdsa_verify(b.public_key.as_ref(), msg_hash.as_ref(), sig1).is_err());
            sig1[63] = as<u8>(sig1[63] ^ 0x01u);
            check_true("P-256 verify tampered fails", p256_ecdsa_verify(a.public_key.as_ref(), msg_hash.as_ref(), sig1).is_err());
        }

        // Fixed CAVP vector (d = 1 -> Q = G).
        StaticArray<u8, 32> d1{};
        d1[31] = 1u;
        StaticArray<u8, 65> pub_g{};
        check_true("P-256 d=1 pub ok", p256_public_key(d1, pub_g).is_ok());
        check_eq_str("P-256 G uncompressed", to_hex(pub_g.as_ref()).as_ref(),
                     "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
                     "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5");
    }

    // Constant-Time Montgomery RSA (1024/2048), Bleichenbacher/Manger checks, ASN.1 DER, and OPC UA X.509/CRL PKI.
    {
        LeakCheckScope leak_scope;

        // 1. Strict ASN.1 DER negative checks (X.690 canonical rules).
        {
            const u8 bad_indef[] = {0x30u, 0x80u, 0x00u, 0x00u};
            const u8 bad_nonmin_len[] = {0x04u, 0x81u, 0x01u, 0xAAu};
            const u8 bad_leadzero_len[] = {0x04u, 0x82u, 0x00u, 0x80u};
            const u8 bad_nonmin_int[] = {0x02u, 0x02u, 0x00u, 0x01u};
            const u8 bad_neg_int[] = {0x02u, 0x01u, 0x80u};
            const u8 bad_bitstr[] = {0x03u, 0x02u, 0x03u, 0xFFu}; // lower 3 unused bits non-zero
            const u8 bad_feb29[] = {0x18u, 0x0Fu, '2','0','2','3','0','2','2','9','1','2','0','0','0','0','Z'};
            const u8 good_feb29[] = {0x18u, 0x0Fu, '2','0','2','4','0','2','2','9','1','2','0','0','0','0','Z'};

            DerTlv tlv{};
            ByteRef mag{};
            u8 unused = 0u;
            i64 ts = 0;
            check_true("DER reject indef len", !DerCursor(ByteRef(bad_indef, sizeof(bad_indef))).next(tlv));
            check_true("DER reject nonmin len", !DerCursor(ByteRef(bad_nonmin_len, sizeof(bad_nonmin_len))).next(tlv));
            check_true("DER reject lead0 len", !DerCursor(ByteRef(bad_leadzero_len, sizeof(bad_leadzero_len))).next(tlv));
            check_true("DER reject nonmin int", !DerCursor(ByteRef(bad_nonmin_int, sizeof(bad_nonmin_int))).next_nonneg_integer(mag));
            check_true("DER reject neg int", !DerCursor(ByteRef(bad_neg_int, sizeof(bad_neg_int))).next_nonneg_integer(mag));
            check_true("DER reject dirty bitstr", !DerCursor(ByteRef(bad_bitstr, sizeof(bad_bitstr))).next_bit_string(mag, unused));
            check_true("DER parse bad feb29 tlv", DerCursor(ByteRef(bad_feb29, sizeof(bad_feb29))).next(tlv) && !asn1_parse_time(tlv, ts));
            check_true("DER parse leap feb29 ok", DerCursor(ByteRef(good_feb29, sizeof(good_feb29))).next(tlv) && asn1_parse_time(tlv, ts));
        }

        // 2. RSA-1024 keygen + CRT vs non-CRT equivalence + zero-heap NoAllocScope hot-path proof.
        auto kp1024_r = generate_rsa_keypair(1024u, 65537u);
        check_true("RSA-1024 keygen ok", kp1024_r.is_ok());
        if (kp1024_r.is_ok()) {
            const RsaPrivateKey& priv = kp1024_r.value().private_key;
            const RsaPublicKey& pub = kp1024_r.value().public_key;
            check_true("RSA-1024 bits == 1024", pub.modulus_bits() == 1024u && priv.has_crt());

            const Array<u8> n_be = pub.modulus_be();
            const Array<u8> e_be = pub.exponent_be();
            Array<u8> d_be = priv.private_exponent_be();
            Array<u8> p_be = priv.prime_p_be();
            Array<u8> q_be = priv.prime_q_be();

            // Non-CRT key (n, e, d only) and auto-derived CRT key (n, e, d, p, q) must produce identical signatures.
            auto priv_nocrt_r = RsaPrivateKey::from_components(n_be.as_ref(), e_be.as_ref(), d_be.as_ref());
            auto priv_autocrt_r = RsaPrivateKey::from_components(n_be.as_ref(), e_be.as_ref(), d_be.as_ref(),
                                                                 p_be.as_ref(), q_be.as_ref());
            check_true("RSA non-CRT & auto-CRT init ok",
                       priv_nocrt_r.is_ok() && !priv_nocrt_r.value().has_crt() &&
                       priv_autocrt_r.is_ok() && priv_autocrt_r.value().has_crt());

            // Corrupt q must fail p*q == n check.
            Array<u8> bad_q = q_be.clone();
            bad_q[bad_q.size() - 1u] = as<u8>(bad_q[bad_q.size() - 1u] ^ 0x02u);
            check_true("RSA bad p*q rejected",
                       RsaPrivateKey::from_components(n_be.as_ref(), e_be.as_ref(), d_be.as_ref(),
                                                      p_be.as_ref(), bad_q.as_ref()).is_err());
            // Even modulus must be rejected.
            Array<u8> even_n = n_be.clone();
            even_n[even_n.size() - 1u] = as<u8>(even_n[even_n.size() - 1u] & 0xFEu);
            check_true("RSA even modulus rejected", RsaPublicKey::from_components(even_n.as_ref(), e_be.as_ref()).is_err());

            secure_zero(d_be.as_mut_ref());
            secure_zero(p_be.as_mut_ref());
            secure_zero(q_be.as_mut_ref());
            secure_zero(bad_q.as_mut_ref());

            const StringRef msg_s = "IEC 62541 OPC UA SecureChannel Asymmetric Signature & Key Wrap Payload";
            const ByteRef msg(reinterpret_cast<const u8*>(msg_s.data()), msg_s.size());
            const StringRef label_s = "opcua-oaep-label";
            const ByteRef label(reinterpret_cast<const u8*>(label_s.data()), label_s.size());
            const ByteRef secret32(msg.data(), 32u);

            // Prove 0 heap allocations across all `*_into` RSA operations under NoAllocScope!
            {
                u8 sig_crt[128] = {};
                u8 sig_nocrt[128] = {};
                u8 sig_pss[128] = {};
                u8 ct_v15[128] = {};
                u8 ct_oaep1[128] = {};
                u8 ct_oaep256[128] = {};
                u8 pt_out[128] = {};
                usize pt_len = 0u;

                NoAllocScope no_alloc;
                check_true("RSA PKCS1v15 SHA256 sign CRT",
                           rsa_sign_pkcs1_v15_into(priv, DigestAlgorithm::Sha256, msg, MutByteRef(sig_crt, 128u)).is_ok());
                if (priv_nocrt_r.is_ok()) {
                    check_true("RSA PKCS1v15 SHA256 sign non-CRT",
                               rsa_sign_pkcs1_v15_into(priv_nocrt_r.value(), DigestAlgorithm::Sha256, msg, MutByteRef(sig_nocrt, 128u)).is_ok());
                    check_true("RSA CRT == non-CRT exact match",
                               ct_equal(ByteRef(sig_crt, 128u), ByteRef(sig_nocrt, 128u)));
                }
                check_true("RSA PKCS1v15 SHA256 verify",
                           rsa_verify_pkcs1_v15(pub, DigestAlgorithm::Sha256, msg, ByteRef(sig_crt, 128u)).is_ok());
                check_true("RSA PKCS1v15 SHA1 sign/verify (Basic128Rsa15/Basic256)",
                           rsa_sign_pkcs1_v15_into(priv, DigestAlgorithm::Sha1, msg, MutByteRef(sig_crt, 128u)).is_ok() &&
                           rsa_verify_pkcs1_v15(pub, DigestAlgorithm::Sha1, msg, ByteRef(sig_crt, 128u)).is_ok());

                check_true("RSA PSS SHA256 sign/verify (Aes256_Sha256_RsaPss)",
                           rsa_sign_pss_into(priv, DigestAlgorithm::Sha256, DigestAlgorithm::Sha256, 32u, msg, MutByteRef(sig_pss, 128u)).is_ok() &&
                           rsa_verify_pss(pub, DigestAlgorithm::Sha256, 32u, msg, ByteRef(sig_pss, 128u)).is_ok());

                check_true("RSAES-PKCS1-v1_5 enc/dec",
                           rsa_encrypt_pkcs1_v15_into(pub, secret32, MutByteRef(ct_v15, 128u)).is_ok() &&
                           rsa_decrypt_pkcs1_v15_into(priv, ByteRef(ct_v15, 128u), MutByteRef(pt_out, 128u), pt_len).is_ok() &&
                           pt_len == 32u && ct_equal(ByteRef(pt_out, pt_len), secret32));

                check_true("RSAES-OAEP SHA-1 enc/dec (Basic256Sha256 / Aes128_Sha256_RsaOaep)",
                           rsa_encrypt_oaep_into(pub, DigestAlgorithm::Sha1, DigestAlgorithm::Sha1, ByteRef{}, secret32, MutByteRef(ct_oaep1, 128u)).is_ok() &&
                           rsa_decrypt_oaep_into(priv, DigestAlgorithm::Sha1, DigestAlgorithm::Sha1, ByteRef{}, ByteRef(ct_oaep1, 128u), MutByteRef(pt_out, 128u), pt_len).is_ok() &&
                           pt_len == 32u && ct_equal(ByteRef(pt_out, pt_len), secret32));

                check_true("RSAES-OAEP SHA-256 + label enc/dec (Aes256_Sha256_RsaPss)",
                           rsa_encrypt_oaep_into(pub, DigestAlgorithm::Sha256, DigestAlgorithm::Sha256, label, secret32, MutByteRef(ct_oaep256, 128u)).is_ok() &&
                           rsa_decrypt_oaep_into(priv, DigestAlgorithm::Sha256, DigestAlgorithm::Sha256, label, ByteRef(ct_oaep256, 128u), MutByteRef(pt_out, 128u), pt_len).is_ok() &&
                           pt_len == 32u && ct_equal(ByteRef(pt_out, pt_len), secret32));

                // Wrong OAEP label must fail and zero output buffer.
                check_true("RSAES-OAEP wrong label rejected",
                           rsa_decrypt_oaep_into(priv, DigestAlgorithm::Sha256, DigestAlgorithm::Sha256, ByteRef{}, ByteRef(ct_oaep256, 128u), MutByteRef(pt_out, 128u), pt_len).is_err() &&
                           pt_len == 0u && pt_out[0] == 0u);

                // Bleichenbacher crafted malformed EM block tests via raw_public.
                u8 bad_em[128] = {};
                u8 bad_ct[128] = {};
                for (usize i = 0u; i < 128u; ++i) bad_em[i] = 0xAAu;
                bad_em[0] = 0x00u;
                bad_em[1] = 0x02u;
                bad_em[8] = 0x00u; // PS has only 6 bytes (< 8 minimum!)
                check_true("Bleichenbacher craft raw_public", pub.raw_public(ByteRef(bad_em, 128u), MutByteRef(bad_ct, 128u)).is_ok());
                check_true("Bleichenbacher short PS rejected",
                           rsa_decrypt_pkcs1_v15_into(priv, ByteRef(bad_ct, 128u), MutByteRef(pt_out, 128u), pt_len).code == ErrorCode::VerificationFailed);

                for (usize i = 2u; i < 128u; ++i) bad_em[i] = 0x55u; // No 0x00 separator at all
                check_true("Bleichenbacher no-sep raw_public", pub.raw_public(ByteRef(bad_em, 128u), MutByteRef(bad_ct, 128u)).is_ok());
                check_true("Bleichenbacher no-sep rejected",
                           rsa_decrypt_pkcs1_v15_into(priv, ByteRef(bad_ct, 128u), MutByteRef(pt_out, 128u), pt_len).code == ErrorCode::VerificationFailed);

                check_true("RSA hot-path 0 heap allocations", no_alloc.violations() == 0u);
            }
        }

        // 3. Full OPC UA X.509v3 3-tier PKI (RSA-2048 Root CA -> P-256 Intermediate CA -> RSA-2048 PLC Leaf),
        //    PKCS#8 PEM round-trip, CSR builder, CRL revocation, and granular IEC 62541 X509VerifyStatus checks.
        {
            const i64 base_ts = 1767225600LL; // 2026-01-01T00:00:00Z

            // Root CA (RSA-2048)
            X509CertParams root_params{};
            root_params.common_name = "Keel Industrial Root CA";
            root_params.organization = "Keel Automation";
            root_params.country = "DE";
            root_params.not_before_unix_s = base_ts;
            root_params.validity_days = 3650u;
            root_params.is_ca = true;
            root_params.key_usage_byte0 = kX509KeyUsageKeyCertSign | kX509KeyUsageCrlSign;
            auto root_gen_r = generate_self_signed_x509(root_params, X509KeyKind::Rsa, 2048u);
            check_true("Root CA RSA-2048 gen ok", root_gen_r.is_ok());

            if (root_gen_r.is_ok()) {
                auto root_key_r = X509PrivateKey::from_pem(root_gen_r.value().private_key_pem.as_ref());
                auto root_cert_r = parse_x509_der(root_gen_r.value().cert_der.as_ref());
                check_true("Root CA PKCS#8 PEM & X.509 parse ok",
                           root_key_r.is_ok() && root_cert_r.is_ok() &&
                           root_key_r.value().matches_cert(root_cert_r.value()));

                // Intermediate CA (EC P-256, pathLenConstraint = 0)
                auto inter_key_r = X509PrivateKey::generate(X509KeyKind::EcP256);
                X509CertParams inter_params{};
                inter_params.common_name = "Keel Plant Floor Intermediate CA";
                inter_params.organization = "Keel Automation";
                inter_params.not_before_unix_s = base_ts;
                inter_params.validity_days = 1825u;
                inter_params.is_ca = true;
                inter_params.path_len_constraint = 0u;
                inter_params.key_usage_byte0 = kX509KeyUsageKeyCertSign | kX509KeyUsageCrlSign;
                auto inter_der_r = build_x509_cert_der(inter_params, inter_key_r.value(),
                                                       root_key_r.value(), &root_cert_r.value());
                auto inter_cert_r = parse_x509_der(inter_der_r.value().as_ref());
                check_true("Intermediate CA build & parse ok", inter_der_r.is_ok() && inter_cert_r.is_ok());

                // OPC UA Application Instance Leaf Certificate (RSA-2048)
                auto leaf_key_r = X509PrivateKey::generate(X509KeyKind::Rsa, 2048u);
                const StringRef app_uri = "urn:plc-cell-01:siemens:s7-1500:opcua";
                const StringRef dns_name = "plc-cell-01.plant.local";
                const StringRef ipv4_str = "192.168.10.50";
                const StringRef ipv6_str = "fd00:10::50";
                const StringRef san_uris[1] = {app_uri};
                const StringRef san_dns[1] = {dns_name};
                const StringRef san_ips[2] = {ipv4_str, ipv6_str};

                X509CertParams leaf_params{};
                leaf_params.common_name = "PLC Cell 01";
                leaf_params.organization = "Keel Factory";
                leaf_params.san_uris = ArrayRef<StringRef>(san_uris, 1u);
                leaf_params.san_dns = ArrayRef<StringRef>(san_dns, 1u);
                leaf_params.san_ip_strs = ArrayRef<StringRef>(san_ips, 2u);
                leaf_params.not_before_unix_s = base_ts + 3600LL;
                leaf_params.validity_days = 365u;
                leaf_params.is_ca = false;
                leaf_params.key_usage_byte0 = kX509KeyUsageOpcUaRsaApp;
                leaf_params.eku_server_auth = true;
                leaf_params.eku_client_auth = true;

                auto leaf_der_r = build_x509_cert_der(leaf_params, leaf_key_r.value(),
                                                      inter_key_r.value(), &inter_cert_r.value());
                auto leaf_cert_r = parse_x509_der(leaf_der_r.value().as_ref());
                check_true("OPC UA Leaf build & parse ok",
                           leaf_der_r.is_ok() && leaf_cert_r.is_ok() &&
                           leaf_key_r.value().matches_cert(leaf_cert_r.value()));

                // Test PKCS#10 CSR generation for GDS Part 12
                auto csr_r = build_x509_csr_der(leaf_params, leaf_key_r.value());
                check_true("PKCS#10 CSR build ok", csr_r.is_ok() && csr_r.value().size() > 256u);

                // Test TLS 1.3 RSA-PSS signing/verification with leaf key & cert
                const ByteRef transcript(reinterpret_cast<const u8*>("tls13-cv-data"), 13u);
                auto tls_sig_r = sign_tls_signature(leaf_key_r.value(), 0x0804u, transcript);
                check_true("TLS 1.3 RSA-PSS sign & verify ok",
                           tls_sig_r.is_ok() &&
                           verify_tls_signature(leaf_cert_r.value(), 0x0804u, transcript, tls_sig_r.value().as_ref()).is_ok());

                const ByteRef peer_chain[2] = {leaf_der_r.value().as_ref(), inter_der_r.value().as_ref()};
                const ByteRef anchors[1] = {root_gen_r.value().cert_der.as_ref()};

                X509VerifyOptions opts{};
                opts.server_name = "192.168.10.50";
                opts.application_uri = app_uri;
                opts.now_unix_s = base_ts + 7200LL;
                opts.required_leaf_key_usage = kX509KeyUsageOpcUaRsaApp;
                opts.require_server_auth_eku = true;
                opts.require_client_auth_eku = true;

                check_true("OPC UA chain valid (IPv4 + AppUri)",
                           verify_x509_chain_ex(ArrayRef<ByteRef>(peer_chain, 2u), ArrayRef<ByteRef>(anchors, 1u), {}, opts) == X509VerifyStatus::Ok);

                opts.server_name = "[fd00:10::50]";
                check_true("OPC UA chain valid (IPv6 + AppUri)",
                           verify_x509_chain_ex(ArrayRef<ByteRef>(peer_chain, 2u), ArrayRef<ByteRef>(anchors, 1u), {}, opts) == X509VerifyStatus::Ok);

                opts.server_name = "plc-cell-01.plant.local";
                check_true("OPC UA chain valid (DNS + AppUri)",
                           verify_x509_chain_ex(ArrayRef<ByteRef>(peer_chain, 2u), ArrayRef<ByteRef>(anchors, 1u), {}, opts) == X509VerifyStatus::Ok);

                // ApplicationUri mismatch & industrial override
                opts.application_uri = "urn:wrong:uri";
                check_true("OPC UA Bad_CertificateUriInvalid mapped",
                           verify_x509_chain_ex(ArrayRef<ByteRef>(peer_chain, 2u), ArrayRef<ByteRef>(anchors, 1u), {}, opts) == X509VerifyStatus::ApplicationUriMismatch);
                opts.ignore_application_uri_mismatch = true;
                check_true("OPC UA Uri override ok",
                           verify_x509_chain_ex(ArrayRef<ByteRef>(peer_chain, 2u), ArrayRef<ByteRef>(anchors, 1u), {}, opts) == X509VerifyStatus::Ok);
                opts.ignore_application_uri_mismatch = false;
                opts.application_uri = app_uri;

                // NAT Hostname mismatch & industrial override
                opts.server_name = "203.0.113.10";
                check_true("OPC UA Bad_CertificateHostNameInvalid mapped",
                           verify_x509_chain_ex(ArrayRef<ByteRef>(peer_chain, 2u), ArrayRef<ByteRef>(anchors, 1u), {}, opts) == X509VerifyStatus::HostnameMismatch);
                opts.ignore_hostname_mismatch = true;
                check_true("OPC UA NAT host override ok",
                           verify_x509_chain_ex(ArrayRef<ByteRef>(peer_chain, 2u), ArrayRef<ByteRef>(anchors, 1u), {}, opts) == X509VerifyStatus::Ok);
                opts.ignore_hostname_mismatch = false;
                opts.server_name = dns_name;

                // Dead PLC RTC clock skew & industrial override
                opts.now_unix_s = 86400LL; // 1970-01-02
                check_true("OPC UA TimeNotYetValid mapped",
                           verify_x509_chain_ex(ArrayRef<ByteRef>(peer_chain, 2u), ArrayRef<ByteRef>(anchors, 1u), {}, opts) == X509VerifyStatus::TimeNotYetValid);
                opts.now_unix_s = base_ts + 500LL * 86400LL;
                check_true("OPC UA TimeExpired mapped",
                           verify_x509_chain_ex(ArrayRef<ByteRef>(peer_chain, 2u), ArrayRef<ByteRef>(anchors, 1u), {}, opts) == X509VerifyStatus::TimeExpired);
                opts.ignore_time_validity = true;
                check_true("OPC UA RTC clock override ok",
                           verify_x509_chain_ex(ArrayRef<ByteRef>(peer_chain, 2u), ArrayRef<ByteRef>(anchors, 1u), {}, opts) == X509VerifyStatus::Ok);
                opts.ignore_time_validity = false;
                opts.now_unix_s = base_ts + 7200LL;

                // CRL missing vs clean CRL vs revoked serial
                opts.require_crl_for_cas = true;
                check_true("OPC UA Bad_CertificateRevocationUnknown when CRL missing",
                           verify_x509_chain_ex(ArrayRef<ByteRef>(peer_chain, 2u), ArrayRef<ByteRef>(anchors, 1u), {}, opts) == X509VerifyStatus::RevocationUnknown);

                auto root_crl_r = build_x509_crl_der(root_cert_r.value(), root_key_r.value(), {}, base_ts, base_ts + 86400LL * 30LL);
                auto inter_crl_clean_r = build_x509_crl_der(inter_cert_r.value(), inter_key_r.value(), {}, base_ts, base_ts + 86400LL * 30LL);
                check_true("CRLs generated ok", root_crl_r.is_ok() && inter_crl_clean_r.is_ok());

                const ByteRef clean_crls[2] = {root_crl_r.value().as_ref(), inter_crl_clean_r.value().as_ref()};
                check_true("OPC UA chain valid with clean CRLs",
                           verify_x509_chain_ex(ArrayRef<ByteRef>(peer_chain, 2u), ArrayRef<ByteRef>(anchors, 1u),
                                                ArrayRef<ByteRef>(clean_crls, 2u), opts) == X509VerifyStatus::Ok);

                const ByteRef revoked_list[1] = {leaf_cert_r.value().serial_raw};
                auto inter_crl_rev_r = build_x509_crl_der(inter_cert_r.value(), inter_key_r.value(),
                                                          ArrayRef<ByteRef>(revoked_list, 1u), base_ts, base_ts + 86400LL * 30LL);
                const ByteRef rev_crls[2] = {root_crl_r.value().as_ref(), inter_crl_rev_r.value().as_ref()};
                check_true("OPC UA Bad_CertificateRevoked mapped",
                           verify_x509_chain_ex(ArrayRef<ByteRef>(peer_chain, 2u), ArrayRef<ByteRef>(anchors, 1u),
                                                ArrayRef<ByteRef>(rev_crls, 2u), opts) == X509VerifyStatus::Revoked);
            }
        }

        check_true("RSA & X.509 PKI zero memory leaks", leak_scope.check() == 0u);
    }

    if (g_failures == 0) {
        stdout_write("ALL keel_crypto tests PASSED.\n");
        return 0;
    }
    const String summary = format("keel_crypto tests FAILED: {} failure(s).\n", g_failures);
    stderr_write(summary.as_ref());
    return 1;
}
