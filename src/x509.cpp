#include "keel/crypto/x509.h"

#include "keel/crypto/ct.h"
#include "keel/crypto/curve25519.h"
#include "keel/crypto/p256.h"
#include "keel/crypto/random.h"
#include "keel/memory.h"
#include "keel/time.h"

namespace keel::crypto {

namespace {

[[nodiscard]] bool bytes_eq(ByteRef a, ByteRef b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    return a.empty() || mem_cmp(a.data(), b.data(), a.size()) == 0;
}

template <usize N>
[[nodiscard]] bool oid_eq(ByteRef oid, const u8 (&lit)[N]) noexcept {
    return oid.size() == N && mem_cmp(oid.data(), lit, N) == 0;
}

[[nodiscard]] constexpr char ascii_lower(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? as<char>(c + ('a' - 'A')) : c;
}

[[nodiscard]] bool ascii_eq_icase(StringRef a, StringRef b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (usize i = 0u; i < a.size(); ++i) {
        if (ascii_lower(a[i]) != ascii_lower(b[i])) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] ByteRef strip_leading_zero_nonempty(ByteRef b) noexcept {
    while (b.size() > 1u && b[0] == 0u) {
        b = b.slice(1u);
    }
    return b;
}

// ---------------------------------------------------------------------------
// Standalone RFC 3986 / RFC 4291 IPv4 and IPv6 literal parser (zero net dep)
// ---------------------------------------------------------------------------
[[nodiscard]] bool parse_ipv4_literal(StringRef s, u8 out[4]) noexcept {
    if (s.empty() || s.size() > 15u) {
        return false;
    }
    usize part = 0u;
    u32 val = 0u;
    usize digits = 0u;
    bool leading_zero = false;
    for (usize i = 0u; i <= s.size(); ++i) {
        if (i == s.size() || s[i] == '.') {
            if (digits == 0u || val > 255u || part >= 4u) {
                return false;
            }
            out[part++] = as<u8>(val);
            val = 0u;
            digits = 0u;
            leading_zero = false;
        } else {
            const char c = s[i];
            if (c < '0' || c > '9' || leading_zero || digits >= 3u) {
                return false;
            }
            if (digits == 0u && c == '0') {
                leading_zero = true;
            }
            val = val * 10u + as<u32>(c - '0');
            ++digits;
        }
    }
    return part == 4u;
}

[[nodiscard]] i32 hex_digit_val(char c) noexcept {
    if (c >= '0' && c <= '9') return as<i32>(c - '0');
    if (c >= 'a' && c <= 'f') return as<i32>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return as<i32>(c - 'A' + 10);
    return -1;
}

[[nodiscard]] bool parse_ipv6_literal(StringRef s, u8 out[16]) noexcept {
    if (s.size() < 2u) {
        return false;
    }
    u16 groups[8] = {};
    usize head_count = 0u;
    Optional<usize> compress_pos{};

    usize i = 0u;
    if (s[0] == ':') {
        if (s[1] != ':') {
            return false;
        }
        compress_pos = 0u;
        i = 2u;
        if (i == s.size()) {
            mem_set(out, 0, 16u);
            return true;
        }
    }

    while (i < s.size()) {
        if (head_count >= 8u) {
            return false;
        }
        // Check for embedded trailing IPv4 dotted-quad (e.g. ::ffff:127.0.0.1).
        const usize next_colon = s.find(':', i);
        const StringRef token = (next_colon == kInvalidIndex) ? s.substr(i) : s.substr(i, next_colon - i);
        if (next_colon == kInvalidIndex && token.find('.') != kInvalidIndex) {
            if (head_count > 6u) {
                return false;
            }
            u8 v4[4] = {};
            if (!parse_ipv4_literal(token, v4)) {
                return false;
            }
            groups[head_count++] = as<u16>((as<u16>(v4[0]) << 8u) | as<u16>(v4[1]));
            groups[head_count++] = as<u16>((as<u16>(v4[2]) << 8u) | as<u16>(v4[3]));
            i = s.size();
            break;
        }

        if (token.empty() || token.size() > 4u) {
            return false;
        }
        u32 gval = 0u;
        for (usize k = 0u; k < token.size(); ++k) {
            const i32 hv = hex_digit_val(token[k]);
            if (hv < 0) {
                return false;
            }
            gval = (gval << 4u) | as<u32>(hv);
        }
        groups[head_count++] = as<u16>(gval);

        if (next_colon == kInvalidIndex) {
            i = s.size();
            break;
        }
        i = next_colon + 1u;
        if (i == s.size()) {
            return false; // Trailing single ':'
        }
        if (s[i] == ':') {
            if (compress_pos.has_value()) {
                return false; // Multiple '::'
            }
            compress_pos = head_count;
            ++i;
            if (i == s.size()) {
                break;
            }
        }
    }

    if (compress_pos.has_value()) {
        if (head_count >= 8u) {
            return false;
        }
        const usize cpos = compress_pos.value();
        const usize tail_count = head_count - cpos;
        const usize zeros_to_insert = 8u - head_count;
        for (usize t = tail_count; t > 0u; --t) {
            groups[cpos + zeros_to_insert + t - 1u] = groups[cpos + t - 1u];
        }
        for (usize z = 0u; z < zeros_to_insert; ++z) {
            groups[cpos + z] = 0u;
        }
    } else if (head_count != 8u) {
        return false;
    }

    for (usize g = 0u; g < 8u; ++g) {
        out[g * 2u] = as<u8>((groups[g] >> 8u) & 0xFFu);
        out[g * 2u + 1u] = as<u8>(groups[g] & 0xFFu);
    }
    return true;
}

[[nodiscard]] bool parse_ip_literal(StringRef host, u8 out[16], usize& len_out) noexcept {
    StringRef clean = host;
    if (clean.size() >= 2u && clean.front() == '[' && clean.back() == ']') {
        clean = clean.substr(1u, clean.size() - 2u);
    }
    if (parse_ipv4_literal(clean, out)) {
        len_out = 4u;
        return true;
    }
    if (parse_ipv6_literal(clean, out)) {
        len_out = 16u;
        return true;
    }
    len_out = 0u;
    return false;
}

// ---------------------------------------------------------------------------
// Well-known ASN.1 OID bodies (content octets only)
// ---------------------------------------------------------------------------
constexpr u8 kOidEcPublicKey[]       = {0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x02u, 0x01u};
constexpr u8 kOidPrime256v1[]        = {0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x03u, 0x01u, 0x07u};
constexpr u8 kOidEd25519[]           = {0x2Bu, 0x65u, 0x70u};
constexpr u8 kOidRsaEncryption[]     = {0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x01u};
constexpr u8 kOidRsaPkcs1Sha1[]      = {0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x05u};
constexpr u8 kOidRsaPkcs1Sha256[]    = {0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x0Bu};
constexpr u8 kOidRsaPkcs1Sha384[]    = {0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x0Cu};
constexpr u8 kOidRsaPkcs1Sha512[]    = {0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x0Du};
constexpr u8 kOidRsaPss[]            = {0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x0Au};
constexpr u8 kOidEcdsaSha256[]       = {0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x04u, 0x03u, 0x02u};
constexpr u8 kOidEcdsaSha384[]       = {0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x04u, 0x03u, 0x03u};
constexpr u8 kOidEcdsaSha512[]       = {0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x04u, 0x03u, 0x04u};
constexpr u8 kOidSha256[]            = {0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x01u};
constexpr u8 kOidSha384[]            = {0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x02u};
constexpr u8 kOidSha512[]            = {0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x03u};

// X.500 Distinguished Name attribute OIDs
constexpr u8 kOidCommonName[]        = {0x55u, 0x04u, 0x03u};
constexpr u8 kOidCountry[]           = {0x55u, 0x04u, 0x06u};
constexpr u8 kOidOrganization[]      = {0x55u, 0x04u, 0x0Au};
constexpr u8 kOidOrgUnit[]           = {0x55u, 0x04u, 0x0Bu};

// X.509v3 & PKCS#9 extension OIDs
constexpr u8 kOidSubjectKeyId[]      = {0x55u, 0x1Du, 0x0Eu};
constexpr u8 kOidKeyUsage[]          = {0x55u, 0x1Du, 0x0Fu};
constexpr u8 kOidSan[]               = {0x55u, 0x1Du, 0x11u};
constexpr u8 kOidBasicConstraints[]  = {0x55u, 0x1Du, 0x13u};
constexpr u8 kOidCrlNumber[]         = {0x55u, 0x1Du, 0x14u};
constexpr u8 kOidAuthorityKeyId[]    = {0x55u, 0x1Du, 0x23u};
constexpr u8 kOidExtKeyUsage[]       = {0x55u, 0x1Du, 0x25u};
constexpr u8 kOidEkuAny[]            = {0x55u, 0x1Du, 0x25u, 0x00u};
constexpr u8 kOidEkuServerAuth[]     = {0x2Bu, 0x06u, 0x01u, 0x05u, 0x05u, 0x07u, 0x03u, 0x01u};
constexpr u8 kOidEkuClientAuth[]     = {0x2Bu, 0x06u, 0x01u, 0x05u, 0x05u, 0x07u, 0x03u, 0x02u};
constexpr u8 kOidPkcs9ExtReq[]       = {0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u, 0x0Eu};

[[nodiscard]] bool parse_sig_alg_id(ByteRef seq_val, X509SigKind& out_sig, u32& out_pss_salt_len) noexcept {
    out_sig = X509SigKind::Unknown;
    out_pss_salt_len = 0u;
    DerCursor c(seq_val);
    DerTlv oid{};
    if (!c.expect(kAsn1TagOid, oid)) {
        return false;
    }
    if (oid_eq(oid.value, kOidEcdsaSha256))    { out_sig = X509SigKind::EcdsaSha256; return true; }
    if (oid_eq(oid.value, kOidEcdsaSha384))    { out_sig = X509SigKind::EcdsaSha384; return true; }
    if (oid_eq(oid.value, kOidEcdsaSha512))    { out_sig = X509SigKind::EcdsaSha512; return true; }
    if (oid_eq(oid.value, kOidEd25519))        { out_sig = X509SigKind::Ed25519; return true; }
    if (oid_eq(oid.value, kOidRsaPkcs1Sha1))   { out_sig = X509SigKind::RsaPkcs1Sha1; return true; }
    if (oid_eq(oid.value, kOidRsaPkcs1Sha256)) { out_sig = X509SigKind::RsaPkcs1Sha256; return true; }
    if (oid_eq(oid.value, kOidRsaPkcs1Sha384)) { out_sig = X509SigKind::RsaPkcs1Sha384; return true; }
    if (oid_eq(oid.value, kOidRsaPkcs1Sha512)) { out_sig = X509SigKind::RsaPkcs1Sha512; return true; }

    if (oid_eq(oid.value, kOidRsaPss)) {
        out_sig = X509SigKind::RsaPssSha256;
        out_pss_salt_len = 20u; // RFC 4055 default
        DerTlv params{};
        if (c.expect(kAsn1TagSequence, params)) {
            DerCursor pc(params.value);
            DerTlv field{};
            while (!pc.empty() && pc.next(field)) {
                if (field.tag == 0xA0u) { // [0] hashAlgorithm
                    DerCursor hc(field.value);
                    DerTlv hseq{};
                    if (!hc.expect(kAsn1TagSequence, hseq)) return false;
                    DerCursor hsc(hseq.value);
                    DerTlv hoid{};
                    if (!hsc.expect(kAsn1TagOid, hoid)) return false;
                    if (oid_eq(hoid.value, kOidSha256))      out_sig = X509SigKind::RsaPssSha256;
                    else if (oid_eq(hoid.value, kOidSha384)) out_sig = X509SigKind::RsaPssSha384;
                    else if (oid_eq(hoid.value, kOidSha512)) out_sig = X509SigKind::RsaPssSha512;
                    else return false;
                } else if (field.tag == 0xA2u) { // [2] saltLength
                    DerCursor sc(field.value);
                    u32 sl = 0u;
                    if (!sc.next_u32(sl)) return false;
                    out_pss_salt_len = sl;
                }
            }
        }
        return true;
    }
    return true; // Unknown OID permitted during parse; rejected during signature verification.
}

[[nodiscard]] Error verify_raw_x509_sig(X509SigKind sig_kind,
                                        u32 rsa_pss_salt_len,
                                        ByteRef tbs_raw,
                                        ByteRef sig_raw,
                                        const X509Cert& issuer,
                                        bool allow_sha1) noexcept {
    switch (sig_kind) {
    case X509SigKind::EcdsaSha256:
    case X509SigKind::EcdsaSha384:
    case X509SigKind::EcdsaSha512: {
        if (issuer.key_kind != X509KeyKind::EcP256) {
            return Error{ErrorCode::VerificationFailed, 0};
        }
        StaticArray<u8, 64u> raw_sig{};
        if (!ecdsa_der_to_raw(sig_raw, raw_sig)) {
            return Error{ErrorCode::VerificationFailed, 0};
        }
        const DigestAlgorithm alg =
            (sig_kind == X509SigKind::EcdsaSha256) ? DigestAlgorithm::Sha256
            : (sig_kind == X509SigKind::EcdsaSha384) ? DigestAlgorithm::Sha384
                                                     : DigestAlgorithm::Sha512;
        const usize hlen = digest_output_size(alg);
        u8 hash[kMaxDigestSize] = {};
        Digest d(alg);
        d.update(tbs_raw);
        keel::discard(d.finalize_into(MutByteRef(hash, hlen)));
        return p256_ecdsa_verify(issuer.ec_pub_raw, ByteRef(hash, hlen), raw_sig);
    }
    case X509SigKind::Ed25519: {
        if (issuer.key_kind != X509KeyKind::Ed25519 ||
            issuer.ed25519_pub_raw.size() != 32u ||
            sig_raw.size() != 64u) {
            return Error{ErrorCode::VerificationFailed, 0};
        }
        StaticArray<u8, 32u> pub{};
        StaticArray<u8, 64u> sig{};
        mem_copy(pub.data(), issuer.ed25519_pub_raw.data(), 32u);
        mem_copy(sig.data(), sig_raw.data(), 64u);
        return ed25519_verify(pub, tbs_raw, sig);
    }
    case X509SigKind::RsaPkcs1Sha1: {
        if (!allow_sha1) {
            return Error{ErrorCode::VerificationFailed, 0};
        }
        auto pub_r = issuer.rsa_public_key();
        if (pub_r.is_err()) return Error{ErrorCode::VerificationFailed, 0};
        return rsa_verify_pkcs1_v15(pub_r.value(), DigestAlgorithm::Sha1, tbs_raw, sig_raw);
    }
    case X509SigKind::RsaPkcs1Sha256:
    case X509SigKind::RsaPkcs1Sha384:
    case X509SigKind::RsaPkcs1Sha512: {
        auto pub_r = issuer.rsa_public_key();
        if (pub_r.is_err()) return Error{ErrorCode::VerificationFailed, 0};
        const DigestAlgorithm alg =
            (sig_kind == X509SigKind::RsaPkcs1Sha256) ? DigestAlgorithm::Sha256
            : (sig_kind == X509SigKind::RsaPkcs1Sha384) ? DigestAlgorithm::Sha384
                                                        : DigestAlgorithm::Sha512;
        return rsa_verify_pkcs1_v15(pub_r.value(), alg, tbs_raw, sig_raw);
    }
    case X509SigKind::RsaPssSha256:
    case X509SigKind::RsaPssSha384:
    case X509SigKind::RsaPssSha512: {
        auto pub_r = issuer.rsa_public_key();
        if (pub_r.is_err()) return Error{ErrorCode::VerificationFailed, 0};
        const DigestAlgorithm alg =
            (sig_kind == X509SigKind::RsaPssSha256) ? DigestAlgorithm::Sha256
            : (sig_kind == X509SigKind::RsaPssSha384) ? DigestAlgorithm::Sha384
                                                      : DigestAlgorithm::Sha512;
        return rsa_verify_pss(pub_r.value(), alg, rsa_pss_salt_len, tbs_raw, sig_raw);
    }
    default:
        return Error{ErrorCode::VerificationFailed, 0};
    }
}

[[nodiscard]] bool match_dns_pattern(StringRef pattern, StringRef host) noexcept {
    if (pattern.empty() || host.empty()) {
        return false;
    }
    if (pattern.starts_with("*.")) {
        const StringRef suffix = pattern.substr(1u); // ".example.com"
        if (suffix.size() < 4u || suffix.find('.', 1u) == kInvalidIndex) {
            return false;
        }
        if (host.size() <= suffix.size()) {
            return false;
        }
        const usize label_len = host.size() - suffix.size();
        const StringRef label = host.substr(0u, label_len);
        if (label.empty() || label.find('.') != kInvalidIndex) {
            return false;
        }
        return ascii_eq_icase(host.substr(label_len), suffix);
    }
    return ascii_eq_icase(pattern, host);
}

void append_rdn_attr(Array<u8>& name_body, ByteRef oid, u8 str_tag, StringRef value, Allocator* alloc) {
    if (value.empty()) {
        return;
    }
    Array<u8> attr(alloc);
    der_append_oid(attr, oid);
    der_append_tlv(attr, str_tag, ByteRef(reinterpret_cast<const u8*>(value.data()), value.size()));
    Array<u8> seq(alloc);
    der_append_tlv(seq, kAsn1TagSequence, attr.as_ref());
    der_append_tlv(name_body, kAsn1TagSet, seq.as_ref());
}

[[nodiscard]] Array<u8> build_x500_name_der(const X509CertParams& params, Allocator* alloc) {
    Array<u8> body(alloc);
    if (!params.country.empty()) {
        append_rdn_attr(body, ByteRef(kOidCountry, sizeof(kOidCountry)),
                        kAsn1TagPrintableString, params.country, alloc);
    }
    if (!params.organization.empty()) {
        append_rdn_attr(body, ByteRef(kOidOrganization, sizeof(kOidOrganization)),
                        kAsn1TagUtf8String, params.organization, alloc);
    }
    if (!params.organizational_unit.empty()) {
        append_rdn_attr(body, ByteRef(kOidOrgUnit, sizeof(kOidOrgUnit)),
                        kAsn1TagUtf8String, params.organizational_unit, alloc);
    }
    const StringRef cn = params.common_name.empty() ? StringRef("localhost") : params.common_name;
    append_rdn_attr(body, ByteRef(kOidCommonName, sizeof(kOidCommonName)),
                    kAsn1TagUtf8String, cn, alloc);

    Array<u8> out(alloc);
    der_append_tlv(out, kAsn1TagSequence, body.as_ref());
    return out;
}

[[nodiscard]] Result<Array<u8>> encode_sig_alg_for_key(const X509PrivateKey& signer, Allocator* alloc) {
    Array<u8> body(alloc);
    if (signer.kind == X509KeyKind::EcP256) {
        der_append_oid(body, ByteRef(kOidEcdsaSha256, sizeof(kOidEcdsaSha256)));
    } else if (signer.kind == X509KeyKind::Ed25519) {
        der_append_oid(body, ByteRef(kOidEd25519, sizeof(kOidEd25519)));
    } else if (signer.kind == X509KeyKind::Rsa) {
        der_append_oid(body, ByteRef(kOidRsaPkcs1Sha256, sizeof(kOidRsaPkcs1Sha256)));
        der_append_null(body);
    } else {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    Array<u8> out(alloc);
    der_append_tlv(out, kAsn1TagSequence, body.as_ref());
    return out;
}

[[nodiscard]] Result<Array<u8>> sign_x509_tbs(const X509PrivateKey& signer,
                                              ByteRef tbs_der,
                                              Allocator* alloc) {
    if (signer.kind == X509KeyKind::EcP256) {
        const auto h = sha256(tbs_der);
        StaticArray<u8, 64u> raw{};
        KEEL_TRY(p256_ecdsa_sign(signer.scalar, h.as_ref(), raw));
        return ecdsa_raw_to_der(raw, alloc);
    }
    if (signer.kind == X509KeyKind::Ed25519) {
        const auto sig = ed25519_sign(signer.scalar, tbs_der);
        Array<u8> out(alloc);
        out.resize(64u);
        mem_copy(out.data(), sig.data(), 64u);
        return out;
    }
    if (signer.kind == X509KeyKind::Rsa) {
        return rsa_sign_pkcs1_v15(signer.rsa, DigestAlgorithm::Sha256, tbs_der, alloc);
    }
    return Error{ErrorCode::InvalidArgument, 0};
}

[[nodiscard]] Array<u8> build_extensions_seq_der(const X509CertParams& params,
                                                 ByteRef subject_ski,
                                                 ByteRef authority_key_id,
                                                 Allocator* alloc) {
    Array<u8> exts_body(alloc);

    // 1. BasicConstraints (critical)
    {
        Array<u8> bc_body(alloc);
        if (params.is_ca) {
            der_append_bool(bc_body, true);
            if (params.path_len_constraint.has_value()) {
                der_append_u32(bc_body, params.path_len_constraint.value());
            }
        }
        Array<u8> bc_seq(alloc);
        der_append_tlv(bc_seq, kAsn1TagSequence, bc_body.as_ref());

        Array<u8> ext(alloc);
        der_append_oid(ext, ByteRef(kOidBasicConstraints, sizeof(kOidBasicConstraints)));
        der_append_bool(ext, true);
        der_append_octet_string(ext, bc_seq.as_ref());
        der_append_tlv(exts_body, kAsn1TagSequence, ext.as_ref());
    }

    // 2. KeyUsage (critical)
    if (params.key_usage_byte0 != 0u) {
        u8 unused = 0u;
        while (unused < 7u && ((params.key_usage_byte0 >> unused) & 1u) == 0u) {
            ++unused;
        }
        Array<u8> ku_bs(alloc);
        der_append_bit_string(ku_bs, ByteRef(&params.key_usage_byte0, 1u), unused);

        Array<u8> ext(alloc);
        der_append_oid(ext, ByteRef(kOidKeyUsage, sizeof(kOidKeyUsage)));
        der_append_bool(ext, true);
        der_append_octet_string(ext, ku_bs.as_ref());
        der_append_tlv(exts_body, kAsn1TagSequence, ext.as_ref());
    }

    // 3. ExtendedKeyUsage (non-critical, leaf certificates)
    if (!params.is_ca && (params.eku_server_auth || params.eku_client_auth)) {
        Array<u8> eku_body(alloc);
        if (params.eku_server_auth) {
            der_append_oid(eku_body, ByteRef(kOidEkuServerAuth, sizeof(kOidEkuServerAuth)));
        }
        if (params.eku_client_auth) {
            der_append_oid(eku_body, ByteRef(kOidEkuClientAuth, sizeof(kOidEkuClientAuth)));
        }
        Array<u8> eku_seq(alloc);
        der_append_tlv(eku_seq, kAsn1TagSequence, eku_body.as_ref());

        Array<u8> ext(alloc);
        der_append_oid(ext, ByteRef(kOidExtKeyUsage, sizeof(kOidExtKeyUsage)));
        der_append_octet_string(ext, eku_seq.as_ref());
        der_append_tlv(exts_body, kAsn1TagSequence, ext.as_ref());
    }

    // 4. SubjectKeyIdentifier
    if (!subject_ski.empty()) {
        Array<u8> ski_oct(alloc);
        der_append_octet_string(ski_oct, subject_ski);

        Array<u8> ext(alloc);
        der_append_oid(ext, ByteRef(kOidSubjectKeyId, sizeof(kOidSubjectKeyId)));
        der_append_octet_string(ext, ski_oct.as_ref());
        der_append_tlv(exts_body, kAsn1TagSequence, ext.as_ref());
    }

    // 5. AuthorityKeyIdentifier
    if (!authority_key_id.empty()) {
        Array<u8> aki_body(alloc);
        der_append_tlv(aki_body, 0x80u, authority_key_id); // [0] IMPLICIT KeyIdentifier
        Array<u8> aki_seq(alloc);
        der_append_tlv(aki_seq, kAsn1TagSequence, aki_body.as_ref());

        Array<u8> ext(alloc);
        der_append_oid(ext, ByteRef(kOidAuthorityKeyId, sizeof(kOidAuthorityKeyId)));
        der_append_octet_string(ext, aki_seq.as_ref());
        der_append_tlv(exts_body, kAsn1TagSequence, ext.as_ref());
    }

    // 6. SubjectAltName (URI [6], DNS [2], IP [7])
    Array<u8> san_list(alloc);
    for (usize i = 0u; i < params.san_uris.size(); ++i) {
        const StringRef uri = params.san_uris[i];
        if (!uri.empty()) {
            der_append_tlv(san_list, 0x86u,
                           ByteRef(reinterpret_cast<const u8*>(uri.data()), uri.size()));
        }
    }
    for (usize i = 0u; i < params.san_dns.size(); ++i) {
        const StringRef dns = params.san_dns[i];
        if (!dns.empty()) {
            der_append_tlv(san_list, 0x82u,
                           ByteRef(reinterpret_cast<const u8*>(dns.data()), dns.size()));
        }
    }
    for (usize i = 0u; i < params.san_ip_strs.size(); ++i) {
        u8 ip_bytes[16] = {};
        usize ip_len = 0u;
        if (parse_ip_literal(params.san_ip_strs[i], ip_bytes, ip_len)) {
            der_append_tlv(san_list, 0x87u, ByteRef(ip_bytes, ip_len));
        }
    }
    if (params.include_localhost_sans) {
        const StringRef cn = params.common_name.empty() ? StringRef("localhost") : params.common_name;
        u8 cn_ip[16] = {};
        usize cn_ip_len = 0u;
        if (parse_ip_literal(cn, cn_ip, cn_ip_len)) {
            der_append_tlv(san_list, 0x87u, ByteRef(cn_ip, cn_ip_len));
        } else {
            der_append_tlv(san_list, 0x82u,
                           ByteRef(reinterpret_cast<const u8*>(cn.data()), cn.size()));
        }
        if (!ascii_eq_icase(cn, "localhost")) {
            const StringRef lh("localhost");
            der_append_tlv(san_list, 0x82u,
                           ByteRef(reinterpret_cast<const u8*>(lh.data()), lh.size()));
        }
        const u8 lo4[4] = {127u, 0u, 0u, 1u};
        const u8 lo6[16] = {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 1u};
        der_append_tlv(san_list, 0x87u, ByteRef(lo4, 4u));
        der_append_tlv(san_list, 0x87u, ByteRef(lo6, 16u));
    }

    if (!san_list.empty()) {
        Array<u8> san_seq(alloc);
        der_append_tlv(san_seq, kAsn1TagSequence, san_list.as_ref());

        Array<u8> ext(alloc);
        der_append_oid(ext, ByteRef(kOidSan, sizeof(kOidSan)));
        der_append_octet_string(ext, san_seq.as_ref());
        der_append_tlv(exts_body, kAsn1TagSequence, ext.as_ref());
    }

    Array<u8> exts_seq(alloc);
    der_append_tlv(exts_seq, kAsn1TagSequence, exts_body.as_ref());
    return exts_seq;
}

} // namespace

// ============================================================================
// X509Cert methods
// ============================================================================
StaticArray<u8, 20u> X509Cert::sha1_thumbprint() const noexcept {
    return Sha1::hash(der_raw);
}

StaticArray<u8, 32u> X509Cert::sha256_thumbprint() const noexcept {
    return sha256(der_raw);
}

Result<RsaPublicKey> X509Cert::rsa_public_key() const noexcept {
    if (key_kind != X509KeyKind::Rsa || rsa_n_raw.empty() || rsa_e_raw.empty()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    return RsaPublicKey::from_components(rsa_n_raw, rsa_e_raw);
}

// ============================================================================
// X509PrivateKey
// ============================================================================
X509PrivateKey::~X509PrivateKey() noexcept {
    clear();
}

X509PrivateKey::X509PrivateKey(X509PrivateKey&& other) noexcept
    : kind(other.kind),
      scalar(other.scalar),
      ec_pub(other.ec_pub),
      ed_pub(other.ed_pub),
      rsa(keel::move(other.rsa)) {
    other.clear();
}

X509PrivateKey& X509PrivateKey::operator=(X509PrivateKey&& other) noexcept {
    if (this != &other) {
        clear();
        kind = other.kind;
        scalar = other.scalar;
        ec_pub = other.ec_pub;
        ed_pub = other.ed_pub;
        rsa = keel::move(other.rsa);
        other.clear();
    }
    return *this;
}

void X509PrivateKey::clear() noexcept {
    secure_zero(scalar.as_mut_ref());
    secure_zero(ec_pub.as_mut_ref());
    secure_zero(ed_pub.as_mut_ref());
    rsa.clear();
    kind = X509KeyKind::Unknown;
}

bool X509PrivateKey::valid() const noexcept {
    if (kind == X509KeyKind::EcP256 || kind == X509KeyKind::Ed25519) {
        return true;
    }
    if (kind == X509KeyKind::Rsa) {
        return rsa.valid();
    }
    return false;
}

bool X509PrivateKey::matches_cert(const X509Cert& cert) const noexcept {
    if (kind != cert.key_kind) {
        return false;
    }
    if (kind == X509KeyKind::EcP256) {
        return bytes_eq(ec_pub.as_ref(), cert.ec_pub_raw);
    }
    if (kind == X509KeyKind::Ed25519) {
        return bytes_eq(ed_pub.as_ref(), cert.ed25519_pub_raw);
    }
    if (kind == X509KeyKind::Rsa && rsa.valid()) {
        const usize k = rsa.modulus_bytes();
        if (cert.rsa_n_raw.size() != k) {
            return false;
        }
        u8 n_buf[kRsaMaxBytes] = {};
        if (rsa.public_key().export_modulus_be(MutByteRef(n_buf, k)).is_err()) {
            return false;
        }
        if (!bytes_eq(ByteRef(n_buf, k), cert.rsa_n_raw)) {
            return false;
        }
        const Array<u8> e_buf = rsa.public_key().exponent_be();
        return bytes_eq(e_buf.as_ref(), cert.rsa_e_raw);
    }
    return false;
}

Result<X509PrivateKey> X509PrivateKey::generate(X509KeyKind key_kind, u32 rsa_bits) noexcept {
    X509PrivateKey out{};
    if (key_kind == X509KeyKind::EcP256) {
        auto kp = generate_p256_keypair();
        if (kp.is_err()) return kp.error();
        out.kind = X509KeyKind::EcP256;
        out.scalar = kp.value().secret_key;
        out.ec_pub = kp.value().public_key;
        return out;
    }
    if (key_kind == X509KeyKind::Ed25519) {
        auto kp = generate_ed25519_keypair();
        if (kp.is_err()) return kp.error();
        out.kind = X509KeyKind::Ed25519;
        out.scalar = kp.value().seed;
        out.ed_pub = kp.value().public_key;
        return out;
    }
    if (key_kind == X509KeyKind::Rsa) {
        auto kp = generate_rsa_keypair(rsa_bits);
        if (kp.is_err()) return kp.error();
        out.kind = X509KeyKind::Rsa;
        out.rsa = keel::move(kp.value().private_key);
        return out;
    }
    return Error{ErrorCode::InvalidArgument, 0};
}

Result<X509PrivateKey> X509PrivateKey::from_sec1_ec_der(ByteRef der) noexcept {
    DerCursor c(der);
    DerTlv seq{};
    if (!c.expect(kAsn1TagSequence, seq) || !c.empty()) {
        return Error{ErrorCode::InvalidData, 0};
    }
    DerCursor sc(seq.value);
    u32 ver = 0u;
    DerTlv priv{};
    if (!sc.next_u32(ver) || ver != 1u || !sc.expect(kAsn1TagOctetString, priv)) {
        return Error{ErrorCode::InvalidData, 0};
    }
    if (priv.value.empty() || priv.value.size() > 32u) {
        return Error{ErrorCode::InvalidData, 0};
    }
    // If optional [0] curve OID is present, verify it is prime256v1.
    while (!sc.empty()) {
        DerTlv opt{};
        if (!sc.next(opt)) return Error{ErrorCode::InvalidData, 0};
        if (opt.tag == 0xA0u) {
            DerCursor oc(opt.value);
            DerTlv oid{};
            if (!oc.expect(kAsn1TagOid, oid) || !oid_eq(oid.value, kOidPrime256v1)) {
                return Error{ErrorCode::NotSupported, 0};
            }
        }
    }

    X509PrivateKey out{};
    out.kind = X509KeyKind::EcP256;
    out.scalar.fill(0u);
    mem_copy(out.scalar.data() + (32u - priv.value.size()), priv.value.data(), priv.value.size());
    if (p256_public_key(out.scalar, out.ec_pub).is_err()) {
        out.clear();
        return Error{ErrorCode::InvalidData, 0};
    }
    return out;
}

Result<X509PrivateKey> X509PrivateKey::from_pkcs1_rsa_der(ByteRef der) noexcept {
    DerCursor c(der);
    DerTlv seq{};
    if (!c.expect(kAsn1TagSequence, seq) || !c.empty()) {
        return Error{ErrorCode::InvalidData, 0};
    }
    DerCursor sc(seq.value);
    u32 ver = 0u;
    ByteRef n{}, e{}, d{}, p{}, q{}, dp{}, dq{}, qinv{};
    if (!sc.next_u32(ver) || ver > 1u ||
        !sc.next_nonneg_integer(n) ||
        !sc.next_nonneg_integer(e) ||
        !sc.next_nonneg_integer(d) ||
        !sc.next_nonneg_integer(p) ||
        !sc.next_nonneg_integer(q) ||
        !sc.next_nonneg_integer(dp) ||
        !sc.next_nonneg_integer(dq) ||
        !sc.next_nonneg_integer(qinv)) {
        return Error{ErrorCode::InvalidData, 0};
    }

    X509PrivateKey out{};
    const Error err = out.rsa.init(n, e, d, p, q, dp, dq, qinv);
    if (err.is_err()) {
        return err;
    }
    out.kind = X509KeyKind::Rsa;
    return out;
}

Result<X509PrivateKey> X509PrivateKey::from_pkcs8_der(ByteRef der) noexcept {
    DerCursor c(der);
    DerTlv seq{};
    if (!c.expect(kAsn1TagSequence, seq) || !c.empty()) {
        return Error{ErrorCode::InvalidData, 0};
    }
    DerCursor sc(seq.value);
    u32 ver = 0u;
    DerTlv alg{}, priv_oct{};
    if (!sc.next_u32(ver) || ver > 1u ||
        !sc.expect(kAsn1TagSequence, alg) ||
        !sc.expect(kAsn1TagOctetString, priv_oct)) {
        return Error{ErrorCode::InvalidData, 0};
    }
    DerCursor ac(alg.value);
    DerTlv aoid{};
    if (!ac.expect(kAsn1TagOid, aoid)) {
        return Error{ErrorCode::InvalidData, 0};
    }

    if (oid_eq(aoid.value, kOidRsaEncryption)) {
        return from_pkcs1_rsa_der(priv_oct.value);
    }
    if (oid_eq(aoid.value, kOidEcPublicKey)) {
        DerTlv curve_oid{};
        if (!ac.expect(kAsn1TagOid, curve_oid) || !oid_eq(curve_oid.value, kOidPrime256v1)) {
            return Error{ErrorCode::NotSupported, 0};
        }
        return from_sec1_ec_der(priv_oct.value);
    }
    if (oid_eq(aoid.value, kOidEd25519)) {
        DerCursor kc(priv_oct.value);
        DerTlv seed_oct{};
        if (!kc.expect(kAsn1TagOctetString, seed_oct) || seed_oct.value.size() != 32u) {
            return Error{ErrorCode::InvalidData, 0};
        }
        X509PrivateKey out{};
        out.kind = X509KeyKind::Ed25519;
        mem_copy(out.scalar.data(), seed_oct.value.data(), 32u);
        ed25519_public_key(out.scalar, out.ed_pub);
        return out;
    }
    return Error{ErrorCode::NotSupported, 0};
}

Result<X509PrivateKey> X509PrivateKey::from_pem(StringRef pem, Allocator* alloc) {
    auto wipe_and_parse = [](Array<u8>& der_buf, Result<X509PrivateKey> (*fn)(ByteRef) noexcept) -> Result<X509PrivateKey> {
        auto res = fn(der_buf.as_ref());
        secure_zero(der_buf.as_mut_ref());
        return res;
    };

    auto pk8 = pem_decode_first(pem, "PRIVATE KEY", alloc);
    if (pk8.is_ok()) {
        return wipe_and_parse(pk8.value(), &from_pkcs8_der);
    }
    if (pk8.error().code != ErrorCode::NotFound) {
        return pk8.error();
    }

    auto pk1 = pem_decode_first(pem, "RSA PRIVATE KEY", alloc);
    if (pk1.is_ok()) {
        return wipe_and_parse(pk1.value(), &from_pkcs1_rsa_der);
    }
    if (pk1.error().code != ErrorCode::NotFound) {
        return pk1.error();
    }

    auto sec1 = pem_decode_first(pem, "EC PRIVATE KEY", alloc);
    if (sec1.is_ok()) {
        return wipe_and_parse(sec1.value(), &from_sec1_ec_der);
    }
    return sec1.error();
}

Result<Array<u8>> X509PrivateKey::to_spki_der(Allocator* alloc) const {
    if (!valid()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    Array<u8> alg_body(alloc);
    Array<u8> spki_body(alloc);

    if (kind == X509KeyKind::EcP256) {
        der_append_oid(alg_body, ByteRef(kOidEcPublicKey, sizeof(kOidEcPublicKey)));
        der_append_oid(alg_body, ByteRef(kOidPrime256v1, sizeof(kOidPrime256v1)));
        der_append_tlv(spki_body, kAsn1TagSequence, alg_body.as_ref());
        der_append_bit_string(spki_body, ec_pub.as_ref());
    } else if (kind == X509KeyKind::Ed25519) {
        der_append_oid(alg_body, ByteRef(kOidEd25519, sizeof(kOidEd25519)));
        der_append_tlv(spki_body, kAsn1TagSequence, alg_body.as_ref());
        der_append_bit_string(spki_body, ed_pub.as_ref());
    } else if (kind == X509KeyKind::Rsa) {
        der_append_oid(alg_body, ByteRef(kOidRsaEncryption, sizeof(kOidRsaEncryption)));
        der_append_null(alg_body);
        der_append_tlv(spki_body, kAsn1TagSequence, alg_body.as_ref());

        const Array<u8> n_be = rsa.public_key().modulus_be(alloc);
        const Array<u8> e_be = rsa.public_key().exponent_be(alloc);
        Array<u8> rsa_pub_body(alloc);
        der_append_uint_be(rsa_pub_body, n_be.as_ref());
        der_append_uint_be(rsa_pub_body, e_be.as_ref());
        Array<u8> rsa_pub_seq(alloc);
        der_append_tlv(rsa_pub_seq, kAsn1TagSequence, rsa_pub_body.as_ref());
        der_append_bit_string(spki_body, rsa_pub_seq.as_ref());
    }

    Array<u8> spki_der(alloc);
    der_append_tlv(spki_der, kAsn1TagSequence, spki_body.as_ref());
    return spki_der;
}

Result<Array<u8>> X509PrivateKey::to_pkcs8_der(Allocator* alloc) const {
    if (!valid()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    Array<u8> alg_body(alloc);
    Array<u8> inner_key(alloc);

    if (kind == X509KeyKind::EcP256) {
        der_append_oid(alg_body, ByteRef(kOidEcPublicKey, sizeof(kOidEcPublicKey)));
        der_append_oid(alg_body, ByteRef(kOidPrime256v1, sizeof(kOidPrime256v1)));

        Array<u8> sec1_body(alloc);
        der_append_u32(sec1_body, 1u);
        der_append_octet_string(sec1_body, scalar.as_ref());
        Array<u8> curve_tlv(alloc);
        der_append_oid(curve_tlv, ByteRef(kOidPrime256v1, sizeof(kOidPrime256v1)));
        der_append_tlv(sec1_body, 0xA0u, curve_tlv.as_ref());
        Array<u8> pub_bs(alloc);
        der_append_bit_string(pub_bs, ec_pub.as_ref());
        der_append_tlv(sec1_body, 0xA1u, pub_bs.as_ref());
        der_append_tlv(inner_key, kAsn1TagSequence, sec1_body.as_ref());
        secure_zero(sec1_body.as_mut_ref());
    } else if (kind == X509KeyKind::Ed25519) {
        der_append_oid(alg_body, ByteRef(kOidEd25519, sizeof(kOidEd25519)));
        der_append_octet_string(inner_key, scalar.as_ref());
    } else if (kind == X509KeyKind::Rsa) {
        if (!rsa.has_crt()) {
            return Error{ErrorCode::NotSupported, 0};
        }
        der_append_oid(alg_body, ByteRef(kOidRsaEncryption, sizeof(kOidRsaEncryption)));
        der_append_null(alg_body);

        Array<u8> n_be = rsa.public_key().modulus_be(alloc);
        Array<u8> e_be = rsa.public_key().exponent_be(alloc);
        Array<u8> d_be = rsa.private_exponent_be(alloc);
        Array<u8> p_be = rsa.prime_p_be(alloc);
        Array<u8> q_be = rsa.prime_q_be(alloc);
        Array<u8> dp_be = rsa.crt_dp_be(alloc);
        Array<u8> dq_be = rsa.crt_dq_be(alloc);
        Array<u8> qi_be = rsa.crt_qinv_be(alloc);

        Array<u8> pk1_body(alloc);
        der_append_u32(pk1_body, 0u);
        der_append_uint_be(pk1_body, n_be.as_ref());
        der_append_uint_be(pk1_body, e_be.as_ref());
        der_append_uint_be(pk1_body, d_be.as_ref());
        der_append_uint_be(pk1_body, p_be.as_ref());
        der_append_uint_be(pk1_body, q_be.as_ref());
        der_append_uint_be(pk1_body, dp_be.as_ref());
        der_append_uint_be(pk1_body, dq_be.as_ref());
        der_append_uint_be(pk1_body, qi_be.as_ref());
        der_append_tlv(inner_key, kAsn1TagSequence, pk1_body.as_ref());

        secure_zero(d_be.as_mut_ref());
        secure_zero(p_be.as_mut_ref());
        secure_zero(q_be.as_mut_ref());
        secure_zero(dp_be.as_mut_ref());
        secure_zero(dq_be.as_mut_ref());
        secure_zero(qi_be.as_mut_ref());
        secure_zero(pk1_body.as_mut_ref());
    }

    Array<u8> pk8_body(alloc);
    der_append_u32(pk8_body, 0u);
    der_append_tlv(pk8_body, kAsn1TagSequence, alg_body.as_ref());
    der_append_octet_string(pk8_body, inner_key.as_ref());
    secure_zero(inner_key.as_mut_ref());

    Array<u8> pk8_der(alloc);
    der_append_tlv(pk8_der, kAsn1TagSequence, pk8_body.as_ref());
    secure_zero(pk8_body.as_mut_ref());
    return pk8_der;
}

Result<String> X509PrivateKey::to_pkcs8_pem(Allocator* alloc) const {
    auto der_r = to_pkcs8_der(alloc);
    if (der_r.is_err()) {
        return der_r.error();
    }
    String pem = pem_encode("PRIVATE KEY", der_r.value().as_ref(), alloc);
    secure_zero(der_r.value().as_mut_ref());
    return pem;
}

// ============================================================================
// X.509v3 Certificate & CRL Parsers
// ============================================================================
Result<X509Cert> parse_x509_der(ByteRef der, Allocator* alloc) {
    X509Cert cert(alloc);
    cert.der_raw = der;

    DerCursor top(der);
    DerTlv cert_seq{};
    if (!top.expect(kAsn1TagSequence, cert_seq) || !top.empty()) {
        return Error{ErrorCode::InvalidData, 0};
    }

    DerCursor cc(cert_seq.value);
    DerTlv tbs{}, sig_alg{};
    ByteRef sig_bits{};
    u8 sig_unused = 0u;
    if (!cc.expect(kAsn1TagSequence, tbs) ||
        !cc.expect(kAsn1TagSequence, sig_alg) ||
        !cc.next_bit_string(sig_bits, sig_unused) ||
        sig_unused != 0u || !cc.empty()) {
        return Error{ErrorCode::InvalidData, 0};
    }
    cert.tbs_raw = tbs.full;
    if (!parse_sig_alg_id(sig_alg.value, cert.sig_kind, cert.rsa_pss_salt_len)) {
        return Error{ErrorCode::InvalidData, 0};
    }
    cert.sig_raw = sig_bits;

    DerCursor tc(tbs.value);
    // Optional [0] EXPLICIT Version
    if (tc.peek_tag() == 0xA0u) {
        DerTlv ver_ctx{};
        if (!tc.next(ver_ctx)) return Error{ErrorCode::InvalidData, 0};
        DerCursor vc(ver_ctx.value);
        u32 ver = 0u;
        if (!vc.next_u32(ver) || ver > 2u || !vc.empty()) {
            return Error{ErrorCode::InvalidData, 0};
        }
    }

    // serialNumber (allow real-world serials; strip single positive sign zero)
    DerTlv serial_tlv{};
    if (!tc.expect(kAsn1TagInteger, serial_tlv) || serial_tlv.value.empty()) {
        return Error{ErrorCode::InvalidData, 0};
    }
    cert.serial_raw = strip_leading_zero_nonempty(serial_tlv.value);

    DerTlv tbs_sig{}, issuer{}, validity{}, subject{}, spki{};
    if (!tc.expect(kAsn1TagSequence, tbs_sig) ||
        !tc.expect(kAsn1TagSequence, issuer) ||
        !tc.expect(kAsn1TagSequence, validity) ||
        !tc.expect(kAsn1TagSequence, subject) ||
        !tc.expect(kAsn1TagSequence, spki)) {
        return Error{ErrorCode::InvalidData, 0};
    }
    cert.issuer_dn_raw = issuer.full;
    cert.subject_dn_raw = subject.full;
    cert.spki_raw = spki.full;

    // Extract Subject DN attributes (CN, O, OU, C).
    DerCursor sdn(subject.value);
    DerTlv rdn_set{};
    while (!sdn.empty() && sdn.expect(kAsn1TagSet, rdn_set)) {
        DerCursor rc(rdn_set.value);
        DerTlv attr{};
        while (!rc.empty() && rc.expect(kAsn1TagSequence, attr)) {
            DerCursor ac(attr.value);
            DerTlv oid{}, val{};
            if (ac.expect(kAsn1TagOid, oid) && ac.next(val)) {
                const StringRef sv(reinterpret_cast<const char*>(val.value.data()), val.value.size());
                if (oid_eq(oid.value, kOidCommonName))        cert.common_name = sv;
                else if (oid_eq(oid.value, kOidOrganization)) cert.organization = sv;
                else if (oid_eq(oid.value, kOidOrgUnit))      cert.organizational_unit = sv;
                else if (oid_eq(oid.value, kOidCountry))      cert.country = sv;
            }
        }
    }

    // Validity
    DerCursor vc(validity.value);
    DerTlv nb{}, na{};
    if (!vc.next(nb) || !vc.next(na) || !vc.empty()) {
        return Error{ErrorCode::InvalidData, 0};
    }
    if (!asn1_parse_time(nb, cert.not_before_unix_s) || !asn1_parse_time(na, cert.not_after_unix_s)) {
        return Error{ErrorCode::InvalidData, 0};
    }

    // SubjectPublicKeyInfo
    DerCursor sc(spki.value);
    DerTlv spki_alg{};
    ByteRef pk_bytes{};
    u8 pk_unused = 0u;
    if (!sc.expect(kAsn1TagSequence, spki_alg) ||
        !sc.next_bit_string(pk_bytes, pk_unused) ||
        pk_unused != 0u || !sc.empty()) {
        return Error{ErrorCode::InvalidData, 0};
    }
    cert.spki_bits_raw = pk_bytes;

    DerCursor ac(spki_alg.value);
    DerTlv pk_oid{};
    if (!ac.expect(kAsn1TagOid, pk_oid)) {
        return Error{ErrorCode::InvalidData, 0};
    }
    if (oid_eq(pk_oid.value, kOidEcPublicKey)) {
        DerTlv curve_oid{};
        if (ac.expect(kAsn1TagOid, curve_oid) && oid_eq(curve_oid.value, kOidPrime256v1) &&
            pk_bytes.size() == 65u && pk_bytes[0] == 0x04u) {
            cert.key_kind = X509KeyKind::EcP256;
            cert.ec_pub_raw = pk_bytes;
        }
    } else if (oid_eq(pk_oid.value, kOidEd25519) && pk_bytes.size() == 32u) {
        cert.key_kind = X509KeyKind::Ed25519;
        cert.ed25519_pub_raw = pk_bytes;
    } else if (oid_eq(pk_oid.value, kOidRsaEncryption)) {
        DerCursor rc(pk_bytes);
        DerTlv rseq{};
        if (rc.expect(kAsn1TagSequence, rseq) && rc.empty()) {
            DerCursor rsc(rseq.value);
            ByteRef n_mag{}, e_mag{};
            if (rsc.next_nonneg_integer(n_mag) && rsc.next_nonneg_integer(e_mag) && rsc.empty()) {
                cert.key_kind = X509KeyKind::Rsa;
                cert.rsa_n_raw = n_mag;
                cert.rsa_e_raw = e_mag;
            }
        }
    }

    // Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3]
    DerTlv opt{};
    while (!tc.empty()) {
        if (!tc.next(opt)) {
            return Error{ErrorCode::InvalidData, 0};
        }
        if (opt.tag != 0xA3u) {
            continue;
        }
        DerCursor ec(opt.value);
        DerTlv ext_seq{};
        if (!ec.expect(kAsn1TagSequence, ext_seq) || !ec.empty()) {
            return Error{ErrorCode::InvalidData, 0};
        }
        DerCursor el(ext_seq.value);
        DerTlv ext{};
        while (!el.empty()) {
            if (!el.expect(kAsn1TagSequence, ext)) {
                return Error{ErrorCode::InvalidData, 0};
            }
            DerCursor xc(ext.value);
            DerTlv eoid{}, next_t{}, eval{};
            if (!xc.expect(kAsn1TagOid, eoid) || !xc.next(next_t)) {
                return Error{ErrorCode::InvalidData, 0};
            }
            bool is_critical = false;
            if (next_t.tag == kAsn1TagBoolean) {
                if (next_t.value.size() != 1u) return Error{ErrorCode::InvalidData, 0};
                is_critical = (next_t.value[0] != 0u);
                if (!xc.next(eval)) return Error{ErrorCode::InvalidData, 0};
            } else {
                eval = next_t;
            }
            if (eval.tag != kAsn1TagOctetString || !xc.empty()) {
                return Error{ErrorCode::InvalidData, 0};
            }

            if (oid_eq(eoid.value, kOidBasicConstraints)) {
                cert.has_basic_constraints = true;
                DerCursor bc(eval.value);
                DerTlv bseq{};
                if (!bc.expect(kAsn1TagSequence, bseq) || !bc.empty()) {
                    return Error{ErrorCode::InvalidData, 0};
                }
                DerCursor bsc(bseq.value);
                if (!bsc.empty() && bsc.peek_tag() == kAsn1TagBoolean) {
                    DerTlv bval{};
                    if (!bsc.next(bval) || bval.value.size() != 1u) {
                        return Error{ErrorCode::InvalidData, 0};
                    }
                    cert.is_ca = (bval.value[0] != 0u);
                }
                if (!bsc.empty()) {
                    u32 pl = 0u;
                    if (!bsc.next_u32(pl) || !bsc.empty()) {
                        return Error{ErrorCode::InvalidData, 0};
                    }
                    cert.has_path_len = true;
                    cert.path_len = pl;
                }
            } else if (oid_eq(eoid.value, kOidSan)) {
                cert.has_san = true;
                DerCursor sanc(eval.value);
                DerTlv sseq{};
                if (!sanc.expect(kAsn1TagSequence, sseq) || !sanc.empty()) {
                    return Error{ErrorCode::InvalidData, 0};
                }
                DerCursor sl(sseq.value);
                DerTlv gname{};
                while (!sl.empty()) {
                    if (!sl.next(gname)) return Error{ErrorCode::InvalidData, 0};
                    if (gname.tag == 0x82u) { // [2] dNSName
                        cert.san_dns.push_back(
                            StringRef(reinterpret_cast<const char*>(gname.value.data()), gname.value.size()));
                    } else if (gname.tag == 0x86u) { // [6] uniformResourceIdentifier
                        cert.san_uris.push_back(
                            StringRef(reinterpret_cast<const char*>(gname.value.data()), gname.value.size()));
                    } else if (gname.tag == 0x87u &&
                               (gname.value.size() == 4u || gname.value.size() == 16u)) { // [7] iPAddress
                        cert.san_ips.push_back(gname.value);
                    }
                }
            } else if (oid_eq(eoid.value, kOidKeyUsage)) {
                DerCursor kc(eval.value);
                ByteRef ku_bits{};
                u8 unused = 0u;
                if (!kc.next_bit_string(ku_bits, unused) || !kc.empty()) {
                    return Error{ErrorCode::InvalidData, 0};
                }
                cert.has_key_usage = true;
                if (ku_bits.size() >= 1u) cert.key_usage_byte0 = ku_bits[0];
                if (ku_bits.size() >= 2u) cert.key_usage_byte1 = ku_bits[1];
            } else if (oid_eq(eoid.value, kOidExtKeyUsage)) {
                DerCursor ec_ku(eval.value);
                DerTlv eseq{};
                if (!ec_ku.expect(kAsn1TagSequence, eseq) || !ec_ku.empty()) {
                    return Error{ErrorCode::InvalidData, 0};
                }
                cert.has_eku = true;
                DerCursor ek(eseq.value);
                DerTlv ku_oid{};
                while (!ek.empty()) {
                    if (!ek.expect(kAsn1TagOid, ku_oid)) return Error{ErrorCode::InvalidData, 0};
                    if (oid_eq(ku_oid.value, kOidEkuAny)) {
                        cert.eku_any = true;
                        cert.eku_server_auth = true;
                        cert.eku_client_auth = true;
                    } else if (oid_eq(ku_oid.value, kOidEkuServerAuth)) {
                        cert.eku_server_auth = true;
                    } else if (oid_eq(ku_oid.value, kOidEkuClientAuth)) {
                        cert.eku_client_auth = true;
                    }
                }
            } else if (oid_eq(eoid.value, kOidSubjectKeyId)) {
                DerCursor skc(eval.value);
                DerTlv oct{};
                if (!skc.expect(kAsn1TagOctetString, oct) || !skc.empty()) {
                    return Error{ErrorCode::InvalidData, 0};
                }
                cert.has_ski = true;
                cert.ski_raw = oct.value;
            } else if (oid_eq(eoid.value, kOidAuthorityKeyId)) {
                DerCursor akc(eval.value);
                DerTlv aseq{};
                if (!akc.expect(kAsn1TagSequence, aseq) || !akc.empty()) {
                    return Error{ErrorCode::InvalidData, 0};
                }
                cert.has_aki = true;
                DerCursor af(aseq.value);
                DerTlv f{};
                while (!af.empty() && af.next(f)) {
                    if (f.tag == 0x80u) cert.aki_key_id_raw = f.value;
                    else if (f.tag == 0x82u) cert.aki_serial_raw = strip_leading_zero_nonempty(f.value);
                }
            } else if (is_critical) {
                return Error{ErrorCode::VerificationFailed, 0};
            }
        }
    }

    return cert;
}

bool X509Crl::is_serial_revoked(ByteRef serial_mag) const noexcept {
    const ByteRef clean = strip_leading_zero_nonempty(serial_mag);
    for (usize i = 0u; i < revoked_serials.size(); ++i) {
        if (bytes_eq(revoked_serials[i], clean)) {
            return true;
        }
    }
    return false;
}

Result<X509Crl> parse_x509_crl_der(ByteRef der, Allocator* alloc) {
    X509Crl crl(alloc);
    crl.der_raw = der;

    DerCursor top(der);
    DerTlv top_seq{};
    if (!top.expect(kAsn1TagSequence, top_seq) || !top.empty()) {
        return Error{ErrorCode::InvalidData, 0};
    }
    DerCursor cc(top_seq.value);
    DerTlv tbs{}, sig_alg{};
    ByteRef sig_bits{};
    u8 sig_unused = 0u;
    if (!cc.expect(kAsn1TagSequence, tbs) ||
        !cc.expect(kAsn1TagSequence, sig_alg) ||
        !cc.next_bit_string(sig_bits, sig_unused) ||
        sig_unused != 0u || !cc.empty()) {
        return Error{ErrorCode::InvalidData, 0};
    }
    crl.tbs_raw = tbs.full;
    if (!parse_sig_alg_id(sig_alg.value, crl.sig_kind, crl.rsa_pss_salt_len)) {
        return Error{ErrorCode::InvalidData, 0};
    }
    crl.sig_raw = sig_bits;

    DerCursor tc(tbs.value);
    if (tc.peek_tag() == kAsn1TagInteger) {
        u32 ver = 0u;
        if (!tc.next_u32(ver) || ver > 1u) {
            return Error{ErrorCode::InvalidData, 0};
        }
    }
    DerTlv inner_alg{}, issuer{}, this_upd{};
    if (!tc.expect(kAsn1TagSequence, inner_alg) ||
        !tc.expect(kAsn1TagSequence, issuer) ||
        !tc.next(this_upd)) {
        return Error{ErrorCode::InvalidData, 0};
    }
    crl.issuer_dn_raw = issuer.full;
    if (!asn1_parse_time(this_upd, crl.this_update_unix_s)) {
        return Error{ErrorCode::InvalidData, 0};
    }

    if (!tc.empty() && (tc.peek_tag() == kAsn1TagUtcTime || tc.peek_tag() == kAsn1TagGeneralizedTime)) {
        DerTlv next_upd{};
        if (!tc.next(next_upd) || !asn1_parse_time(next_upd, crl.next_update_unix_s)) {
            return Error{ErrorCode::InvalidData, 0};
        }
        crl.has_next_update = true;
    }

    // Optional revokedCertificates SEQUENCE OF SEQUENCE { userCertificate INTEGER, revocationDate Time, ... }
    if (!tc.empty() && tc.peek_tag() == kAsn1TagSequence) {
        DerTlv rev_seq{};
        if (!tc.next(rev_seq)) return Error{ErrorCode::InvalidData, 0};
        DerCursor rc(rev_seq.value);
        DerTlv entry{};
        while (!rc.empty()) {
            if (!rc.expect(kAsn1TagSequence, entry)) {
                return Error{ErrorCode::InvalidData, 0};
            }
            DerCursor ec(entry.value);
            DerTlv ser{}, rtime{};
            if (!ec.expect(kAsn1TagInteger, ser) || ser.value.empty() || !ec.next(rtime)) {
                return Error{ErrorCode::InvalidData, 0};
            }
            i64 dummy_ts = 0;
            if (!asn1_parse_time(rtime, dummy_ts)) {
                return Error{ErrorCode::InvalidData, 0};
            }
            crl.revoked_serials.push_back(strip_leading_zero_nonempty(ser.value));
        }
    }

    // Optional crlExtensions [0]
    while (!tc.empty()) {
        DerTlv opt{};
        if (!tc.next(opt)) return Error{ErrorCode::InvalidData, 0};
        if (opt.tag == 0xA0u) {
            DerCursor ec(opt.value);
            DerTlv eseq{};
            if (!ec.expect(kAsn1TagSequence, eseq) || !ec.empty()) {
                return Error{ErrorCode::InvalidData, 0};
            }
            DerCursor el(eseq.value);
            DerTlv ext{};
            while (!el.empty()) {
                if (!el.expect(kAsn1TagSequence, ext)) return Error{ErrorCode::InvalidData, 0};
                DerCursor xc(ext.value);
                DerTlv eoid{}, next_t{}, eval{};
                if (!xc.expect(kAsn1TagOid, eoid) || !xc.next(next_t)) {
                    return Error{ErrorCode::InvalidData, 0};
                }
                bool is_critical = false;
                if (next_t.tag == kAsn1TagBoolean) {
                    if (next_t.value.size() != 1u) return Error{ErrorCode::InvalidData, 0};
                    is_critical = (next_t.value[0] != 0u);
                    if (!xc.next(eval)) return Error{ErrorCode::InvalidData, 0};
                } else {
                    eval = next_t;
                }
                if (eval.tag != kAsn1TagOctetString) return Error{ErrorCode::InvalidData, 0};
                if (oid_eq(eoid.value, kOidAuthorityKeyId)) {
                    DerCursor akc(eval.value);
                    DerTlv aseq{};
                    if (akc.expect(kAsn1TagSequence, aseq)) {
                        crl.has_aki = true;
                        DerCursor af(aseq.value);
                        DerTlv f{};
                        while (!af.empty() && af.next(f)) {
                            if (f.tag == 0x80u) crl.aki_key_id_raw = f.value;
                        }
                    }
                } else if (!oid_eq(eoid.value, kOidCrlNumber) && is_critical) {
                    return Error{ErrorCode::VerificationFailed, 0};
                }
            }
        }
    }

    return crl;
}

// ============================================================================
// Verification & Chain Validation
// ============================================================================
Error verify_x509_cert_signature(const X509Cert& child,
                                 const X509Cert& issuer,
                                 bool allow_sha1) noexcept {
    return verify_raw_x509_sig(child.sig_kind, child.rsa_pss_salt_len, child.tbs_raw, child.sig_raw, issuer, allow_sha1);
}

Error verify_x509_crl_signature(const X509Crl& crl,
                                const X509Cert& issuer,
                                bool allow_sha1) noexcept {
    if (!bytes_eq(crl.issuer_dn_raw, issuer.subject_dn_raw)) {
        return Error{ErrorCode::VerificationFailed, 0};
    }
    if (issuer.has_key_usage && (issuer.key_usage_byte0 & kX509KeyUsageCrlSign) == 0u) {
        return Error{ErrorCode::VerificationFailed, 0};
    }
    return verify_raw_x509_sig(crl.sig_kind, crl.rsa_pss_salt_len, crl.tbs_raw, crl.sig_raw, issuer, allow_sha1);
}

bool verify_x509_hostname(const X509Cert& leaf, StringRef host_or_ip) noexcept {
    if (host_or_ip.empty()) {
        return true;
    }
    u8 ip_bytes[16] = {};
    usize ip_len = 0u;
    if (parse_ip_literal(host_or_ip, ip_bytes, ip_len)) {
        for (usize i = 0u; i < leaf.san_ips.size(); ++i) {
            if (bytes_eq(leaf.san_ips[i], ByteRef(ip_bytes, ip_len))) {
                return true;
            }
        }
        return false;
    }
    StringRef clean = host_or_ip;
    if (clean.size() >= 2u && clean.front() == '[' && clean.back() == ']') {
        clean = clean.substr(1u, clean.size() - 2u);
    }
    if (leaf.has_san && !leaf.san_dns.empty()) {
        for (usize i = 0u; i < leaf.san_dns.size(); ++i) {
            if (match_dns_pattern(leaf.san_dns[i], clean)) {
                return true;
            }
        }
        return false;
    }
    if (leaf.has_san && !leaf.san_ips.empty()) {
        return false;
    }
    return !leaf.common_name.empty() && match_dns_pattern(leaf.common_name, clean);
}

bool verify_x509_application_uri(const X509Cert& leaf, StringRef application_uri) noexcept {
    if (application_uri.empty()) {
        return true;
    }
    for (usize i = 0u; i < leaf.san_uris.size(); ++i) {
        if (leaf.san_uris[i] == application_uri) {
            return true;
        }
    }
    return false;
}

X509VerifyStatus verify_x509_chain_ex(
    ArrayRef<ByteRef> peer_chain_der,
    ArrayRef<ByteRef> trust_anchors_der,
    ArrayRef<ByteRef> crls_der,
    const X509VerifyOptions& options,
    Allocator* alloc) {
    if (peer_chain_der.empty()) {
        return X509VerifyStatus::ParseError;
    }

    Array<X509Cert> chain(alloc);
    for (usize i = 0u; i < peer_chain_der.size(); ++i) {
        auto cr = parse_x509_der(peer_chain_der[i], alloc);
        if (cr.is_err()) {
            return (cr.error().code == ErrorCode::VerificationFailed)
                       ? X509VerifyStatus::KeyUsageInvalid
                       : X509VerifyStatus::ParseError;
        }
        chain.push_back(keel::move(cr.value()));
    }

    if (trust_anchors_der.empty()) {
        return X509VerifyStatus::UntrustedRoot;
    }
    Array<X509Cert> anchors(alloc);
    for (usize i = 0u; i < trust_anchors_der.size(); ++i) {
        auto ar = parse_x509_der(trust_anchors_der[i], alloc);
        if (ar.is_ok()) {
            anchors.push_back(keel::move(ar.value()));
        }
    }
    if (anchors.empty()) {
        return X509VerifyStatus::UntrustedRoot;
    }

    Array<X509Crl> crls(alloc);
    for (usize i = 0u; i < crls_der.size(); ++i) {
        auto crl_r = parse_x509_crl_der(crls_der[i], alloc);
        if (crl_r.is_err()) {
            return X509VerifyStatus::RevocationUnknown;
        }
        crls.push_back(keel::move(crl_r.value()));
    }

    i64 check_time = 0;
    bool enforce_time = false;
    if (!options.ignore_time_validity) {
        if (options.now_unix_s.has_value()) {
            check_time = options.now_unix_s.value();
            enforce_time = true;
        } else {
            const i64 sys_s = wall_clock_ns() / 1000000000LL;
            if (sys_s >= 1577836800LL) {
                check_time = sys_s;
                enforce_time = true;
            }
        }
    }

    auto cert_time_status = [&](const X509Cert& c) noexcept -> X509VerifyStatus {
        if (c.not_before_unix_s > c.not_after_unix_s) {
            return X509VerifyStatus::TimeExpired;
        }
        if (enforce_time) {
            if (check_time < c.not_before_unix_s) return X509VerifyStatus::TimeNotYetValid;
            if (check_time > c.not_after_unix_s)  return X509VerifyStatus::TimeExpired;
        }
        return X509VerifyStatus::Ok;
    };

    auto check_crl_for_pair = [&](const X509Cert& child, const X509Cert& issuer) noexcept -> X509VerifyStatus {
        bool found_valid_crl = false;
        for (usize c = 0u; c < crls.size(); ++c) {
            if (!bytes_eq(crls[c].issuer_dn_raw, issuer.subject_dn_raw)) {
                continue;
            }
            if (verify_x509_crl_signature(crls[c], issuer, options.allow_sha1_signatures).is_err()) {
                continue;
            }
            if (enforce_time) {
                if (check_time < crls[c].this_update_unix_s) {
                    continue;
                }
                if (crls[c].has_next_update && check_time > crls[c].next_update_unix_s) {
                    continue;
                }
            }
            found_valid_crl = true;
            if (crls[c].is_serial_revoked(child.serial_raw)) {
                return X509VerifyStatus::Revoked;
            }
        }
        if (options.require_crl_for_cas && !found_valid_crl) {
            return X509VerifyStatus::RevocationUnknown;
        }
        return X509VerifyStatus::Ok;
    };

    auto count_non_self_issued_intermediates = [&](usize child_idx) noexcept -> usize {
        usize cnt = 0u;
        for (usize k = 1u; k <= child_idx; ++k) {
            if (!bytes_eq(chain[k].subject_dn_raw, chain[k].issuer_dn_raw)) {
                ++cnt;
            }
        }
        return cnt;
    };

    // 1. Establish cryptographic trust path (leaf -> intermediates -> anchor).
    bool trust_ok = false;
    usize verified_top_idx = 0u;
    usize matched_anchor_idx = 0u;
    bool direct_pinned_leaf = false;
    X509VerifyStatus best_trust_err = X509VerifyStatus::UntrustedRoot;

    // 1a. Direct pinned leaf trust anchor match.
    for (usize a = 0u; a < anchors.size(); ++a) {
        if (bytes_eq(chain[0].der_raw, anchors[a].der_raw)) {
            if (bytes_eq(chain[0].issuer_dn_raw, chain[0].subject_dn_raw)) {
                if (verify_x509_cert_signature(chain[0], anchors[a], options.allow_sha1_signatures).is_err()) {
                    return X509VerifyStatus::SignatureInvalid;
                }
            }
            trust_ok = true;
            direct_pinned_leaf = true;
            matched_anchor_idx = a;
            break;
        }
    }

    // 1b. Walk issuer chain upward.
    if (!trust_ok) {
        for (usize i = 0u; i < chain.size(); ++i) {
            if (i > 0u) {
                if (!chain[i].is_ca) {
                    return X509VerifyStatus::BasicConstraintsInvalid;
                }
                if (chain[i].has_key_usage && (chain[i].key_usage_byte0 & kX509KeyUsageKeyCertSign) == 0u) {
                    return X509VerifyStatus::KeyUsageInvalid;
                }
            }

            for (usize a = 0u; a < anchors.size(); ++a) {
                if (!bytes_eq(chain[i].issuer_dn_raw, anchors[a].subject_dn_raw)) {
                    continue;
                }
                const bool self_signed_leaf =
                    (i == 0u && bytes_eq(chain[0].subject_dn_raw, chain[0].issuer_dn_raw) &&
                     bytes_eq(chain[0].subject_dn_raw, anchors[a].subject_dn_raw));
                if (!self_signed_leaf) {
                    if (!anchors[a].is_ca) {
                        best_trust_err = X509VerifyStatus::BasicConstraintsInvalid;
                        continue;
                    }
                    if (anchors[a].has_key_usage &&
                        (anchors[a].key_usage_byte0 & kX509KeyUsageKeyCertSign) == 0u) {
                        best_trust_err = X509VerifyStatus::KeyUsageInvalid;
                        continue;
                    }
                    if (anchors[a].has_path_len &&
                        count_non_self_issued_intermediates(i) > as<usize>(anchors[a].path_len)) {
                        best_trust_err = X509VerifyStatus::BasicConstraintsInvalid;
                        continue;
                    }
                }
                if (verify_x509_cert_signature(chain[i], anchors[a], options.allow_sha1_signatures).is_ok()) {
                    trust_ok = true;
                    verified_top_idx = i;
                    matched_anchor_idx = a;
                    break;
                }
                best_trust_err = X509VerifyStatus::SignatureInvalid;
            }
            if (trust_ok) {
                break;
            }

            if (i + 1u < chain.size()) {
                const X509Cert& issuer = chain[i + 1u];
                if (!bytes_eq(chain[i].issuer_dn_raw, issuer.subject_dn_raw)) {
                    return X509VerifyStatus::UntrustedRoot;
                }
                if (!issuer.is_ca) {
                    return X509VerifyStatus::BasicConstraintsInvalid;
                }
                if (issuer.has_key_usage && (issuer.key_usage_byte0 & kX509KeyUsageKeyCertSign) == 0u) {
                    return X509VerifyStatus::KeyUsageInvalid;
                }
                if (issuer.has_path_len &&
                    count_non_self_issued_intermediates(i) > as<usize>(issuer.path_len)) {
                    return X509VerifyStatus::BasicConstraintsInvalid;
                }
                if (verify_x509_cert_signature(chain[i], issuer, options.allow_sha1_signatures).is_err()) {
                    return X509VerifyStatus::SignatureInvalid;
                }
            }
        }
    }

    if (!trust_ok) {
        return best_trust_err;
    }

    // 2. CRL revocation check along verified path.
    if (!direct_pinned_leaf && (!crls.empty() || options.require_crl_for_cas)) {
        for (usize i = 0u; i < verified_top_idx; ++i) {
            const X509VerifyStatus rs = check_crl_for_pair(chain[i], chain[i + 1u]);
            if (rs != X509VerifyStatus::Ok) {
                return rs;
            }
        }
        const X509VerifyStatus top_rs = check_crl_for_pair(chain[verified_top_idx], anchors[matched_anchor_idx]);
        if (top_rs != X509VerifyStatus::Ok) {
            return top_rs;
        }
    }

    // 3. Validity period checks on leaf, verified intermediates, and matched anchor.
    for (usize i = 0u; i <= verified_top_idx; ++i) {
        const X509VerifyStatus ts = cert_time_status(chain[i]);
        if (ts != X509VerifyStatus::Ok) {
            return ts;
        }
    }
    {
        const X509VerifyStatus ats = cert_time_status(anchors[matched_anchor_idx]);
        if (ats != X509VerifyStatus::Ok) {
            return ats;
        }
    }

    // 4. Leaf KeyUsage & ExtendedKeyUsage checks.
    if (chain[0].has_key_usage && options.required_leaf_key_usage != 0u) {
        if ((chain[0].key_usage_byte0 & options.required_leaf_key_usage) != options.required_leaf_key_usage) {
            return X509VerifyStatus::KeyUsageInvalid;
        }
    }
    if (chain[0].has_eku) {
        if (options.require_server_auth_eku && !chain[0].eku_server_auth) {
            return X509VerifyStatus::ExtendedKeyUsageInvalid;
        }
        if (options.require_client_auth_eku && !chain[0].eku_client_auth) {
            return X509VerifyStatus::ExtendedKeyUsageInvalid;
        }
    }

    // 5. Hostname / IP SubjectAltName check.
    if (!options.ignore_hostname_mismatch && !options.server_name.empty()) {
        if (!verify_x509_hostname(chain[0], options.server_name)) {
            return X509VerifyStatus::HostnameMismatch;
        }
    }

    // 6. OPC UA ApplicationUri SubjectAltName URI check.
    if (!options.ignore_application_uri_mismatch && !options.application_uri.empty()) {
        if (!verify_x509_application_uri(chain[0], options.application_uri)) {
            return X509VerifyStatus::ApplicationUriMismatch;
        }
    }

    return X509VerifyStatus::Ok;
}

Error verify_x509_chain(
    ArrayRef<ByteRef> peer_chain_der,
    ArrayRef<ByteRef> trust_anchors_der,
    StringRef server_name,
    Optional<i64> now_unix_s,
    Allocator* alloc) {
    X509VerifyOptions opts{};
    opts.server_name = server_name;
    opts.now_unix_s = now_unix_s;
    opts.require_server_auth_eku = !server_name.empty();
    const X509VerifyStatus st = verify_x509_chain_ex(peer_chain_der, trust_anchors_der, {}, opts, alloc);
    return (st == X509VerifyStatus::Ok) ? Error::ok() : Error{ErrorCode::VerificationFailed, 0};
}

// ============================================================================
// ECDSA DER <-> Raw & TLS 1.3 Signatures
// ============================================================================
Array<u8> ecdsa_raw_to_der(const StaticArray<u8, 64u>& raw, Allocator* alloc) {
    Array<u8> body(alloc);
    der_append_uint_be(body, ByteRef(raw.data(), 32u));
    der_append_uint_be(body, ByteRef(raw.data() + 32u, 32u));
    Array<u8> out(alloc);
    der_append_tlv(out, kAsn1TagSequence, body.as_ref());
    return out;
}

bool ecdsa_der_to_raw(ByteRef der, StaticArray<u8, 64u>& raw_out) noexcept {
    DerCursor c(der);
    DerTlv seq{};
    if (!c.expect(kAsn1TagSequence, seq) || !c.empty()) {
        return false;
    }
    DerCursor sc(seq.value);
    ByteRef r_mag{}, s_mag{};
    if (!sc.next_nonneg_integer(r_mag) || !sc.next_nonneg_integer(s_mag) || !sc.empty()) {
        return false;
    }
    if (r_mag.empty() || r_mag.size() > 32u || (r_mag.size() == 1u && r_mag[0] == 0u) ||
        s_mag.empty() || s_mag.size() > 32u || (s_mag.size() == 1u && s_mag[0] == 0u)) {
        return false;
    }
    raw_out.fill(0u);
    mem_copy(raw_out.data() + (32u - r_mag.size()), r_mag.data(), r_mag.size());
    mem_copy(raw_out.data() + 32u + (32u - s_mag.size()), s_mag.data(), s_mag.size());
    return true;
}

Error verify_tls_signature(const X509Cert& leaf,
                           u16 scheme,
                           ByteRef signed_content,
                           ByteRef signature) noexcept {
    switch (scheme) {
    case 0x0403u: { // ecdsa_secp256r1_sha256
        if (leaf.key_kind != X509KeyKind::EcP256) return Error{ErrorCode::VerificationFailed, 0};
        StaticArray<u8, 64u> raw{};
        if (!ecdsa_der_to_raw(signature, raw)) return Error{ErrorCode::VerificationFailed, 0};
        const auto h = sha256(signed_content);
        return p256_ecdsa_verify(leaf.ec_pub_raw, h.as_ref(), raw);
    }
    case 0x0807u: { // ed25519
        if (leaf.key_kind != X509KeyKind::Ed25519 || leaf.ed25519_pub_raw.size() != 32u || signature.size() != 64u) {
            return Error{ErrorCode::VerificationFailed, 0};
        }
        StaticArray<u8, 32u> pub{};
        StaticArray<u8, 64u> sig{};
        mem_copy(pub.data(), leaf.ed25519_pub_raw.data(), 32u);
        mem_copy(sig.data(), signature.data(), 64u);
        return ed25519_verify(pub, signed_content, sig);
    }
    case 0x0804u: { // rsa_pss_rsae_sha256
        auto pub_r = leaf.rsa_public_key();
        if (pub_r.is_err()) return Error{ErrorCode::VerificationFailed, 0};
        return rsa_verify_pss(pub_r.value(), DigestAlgorithm::Sha256, 32u, signed_content, signature);
    }
    case 0x0805u: { // rsa_pss_rsae_sha384
        auto pub_r = leaf.rsa_public_key();
        if (pub_r.is_err()) return Error{ErrorCode::VerificationFailed, 0};
        return rsa_verify_pss(pub_r.value(), DigestAlgorithm::Sha384, 48u, signed_content, signature);
    }
    case 0x0806u: { // rsa_pss_rsae_sha512
        auto pub_r = leaf.rsa_public_key();
        if (pub_r.is_err()) return Error{ErrorCode::VerificationFailed, 0};
        return rsa_verify_pss(pub_r.value(), DigestAlgorithm::Sha512, 64u, signed_content, signature);
    }
    default:
        return Error{ErrorCode::NotSupported, 0};
    }
}

Result<Array<u8>> sign_tls_signature(const X509PrivateKey& key,
                                     u16 scheme,
                                     ByteRef signed_content,
                                     Allocator* alloc) {
    if (key.kind == X509KeyKind::EcP256 && scheme == 0x0403u) {
        const auto h = sha256(signed_content);
        StaticArray<u8, 64u> raw{};
        KEEL_TRY(p256_ecdsa_sign(key.scalar, h.as_ref(), raw));
        return ecdsa_raw_to_der(raw, alloc);
    }
    if (key.kind == X509KeyKind::Ed25519 && scheme == 0x0807u) {
        const auto sig = ed25519_sign(key.scalar, signed_content);
        Array<u8> out(alloc);
        out.resize(64u);
        mem_copy(out.data(), sig.data(), 64u);
        return out;
    }
    if (key.kind == X509KeyKind::Rsa && key.rsa.valid()) {
        if (scheme == 0x0804u) return rsa_sign_pss(key.rsa, DigestAlgorithm::Sha256, signed_content, 32u, alloc);
        if (scheme == 0x0805u) return rsa_sign_pss(key.rsa, DigestAlgorithm::Sha384, signed_content, 48u, alloc);
        if (scheme == 0x0806u) return rsa_sign_pss(key.rsa, DigestAlgorithm::Sha512, signed_content, 64u, alloc);
    }
    return Error{ErrorCode::NotSupported, 0};
}

// ============================================================================
// Certificate, CSR, and CRL Builders
// ============================================================================
GeneratedX509Cert::~GeneratedX509Cert() noexcept {
    secure_zero(private_key_pkcs8_der.as_mut_ref());
    if (!private_key_pem.empty()) {
        detail::secure_zero_raw(private_key_pem.data(), private_key_pem.size());
    }
}

Result<Array<u8>> build_x509_cert_der(
    const X509CertParams& params,
    const X509PrivateKey& subject_key,
    const X509PrivateKey& issuer_key,
    const X509Cert* issuer_cert,
    Allocator* alloc) {
    if (!subject_key.valid() || !issuer_key.valid()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    auto spki_r = subject_key.to_spki_der(alloc);
    if (spki_r.is_err()) return spki_r.error();
    const Array<u8>& spki_der = spki_r.value();

    // Compute SubjectKeyIdentifier (RFC 5280 §4.2.1.2 method 1: SHA-1 over subjectPublicKey BIT STRING payload).
    DerCursor sc(spki_der.as_ref());
    DerTlv spki_seq{}, spki_alg{};
    ByteRef spki_bits{};
    u8 unused = 0u;
    if (!sc.expect(kAsn1TagSequence, spki_seq)) return Error{ErrorCode::InvalidData, 0};
    DerCursor ssc(spki_seq.value);
    if (!ssc.expect(kAsn1TagSequence, spki_alg) || !ssc.next_bit_string(spki_bits, unused)) {
        return Error{ErrorCode::InvalidData, 0};
    }
    const StaticArray<u8, 20u> subject_ski = Sha1::hash(spki_bits);

    ByteRef authority_kid = subject_ski.as_ref();
    if (issuer_cert != nullptr) {
        if (issuer_cert->has_ski) {
            authority_kid = issuer_cert->ski_raw;
        } else {
            authority_kid = ByteRef{};
        }
    }

    const Array<u8> subject_name_der = build_x500_name_der(params, alloc);
    const ByteRef issuer_name_der =
        (issuer_cert != nullptr) ? issuer_cert->subject_dn_raw : subject_name_der.as_ref();

    auto sig_alg_r = encode_sig_alg_for_key(issuer_key, alloc);
    if (sig_alg_r.is_err()) return sig_alg_r.error();
    const Array<u8>& sig_alg_der = sig_alg_r.value();

    i64 nb_s = 0;
    if (params.not_before_unix_s.has_value()) {
        nb_s = params.not_before_unix_s.value();
    } else {
        const i64 sys_s = wall_clock_ns() / 1000000000LL;
        nb_s = (sys_s >= 1735689600LL) ? (sys_s - 86400LL) : 1735689600LL;
    }
    const i64 na_s = nb_s + as<i64>(params.validity_days) * 86400LL;
    Array<u8> val_body(alloc);
    der_append_x509_time(val_body, nb_s);
    der_append_x509_time(val_body, na_s);
    Array<u8> validity_der(alloc);
    der_append_tlv(validity_der, kAsn1TagSequence, val_body.as_ref());

    const Array<u8> exts_seq = build_extensions_seq_der(params, subject_ski.as_ref(), authority_kid, alloc);

    u8 serial[16] = {};
    KEEL_TRY(random_bytes(MutByteRef(serial, sizeof(serial))));
    serial[0] = as<u8>((serial[0] & 0x7Fu) | 0x01u);

    Array<u8> tbs_body(alloc);
    const u8 ver_v3[3] = {kAsn1TagInteger, 0x01u, 0x02u};
    der_append_tlv(tbs_body, 0xA0u, ByteRef(ver_v3, sizeof(ver_v3)));
    der_append_uint_be(tbs_body, ByteRef(serial, sizeof(serial)));
    for (usize i = 0u; i < sig_alg_der.size(); ++i) tbs_body.push_back(sig_alg_der[i]);
    for (usize i = 0u; i < issuer_name_der.size(); ++i) tbs_body.push_back(issuer_name_der[i]);
    for (usize i = 0u; i < validity_der.size(); ++i) tbs_body.push_back(validity_der[i]);
    for (usize i = 0u; i < subject_name_der.size(); ++i) tbs_body.push_back(subject_name_der[i]);
    for (usize i = 0u; i < spki_der.size(); ++i) tbs_body.push_back(spki_der[i]);
    der_append_tlv(tbs_body, 0xA3u, exts_seq.as_ref());

    Array<u8> tbs_der(alloc);
    der_append_tlv(tbs_der, kAsn1TagSequence, tbs_body.as_ref());

    auto sig_r = sign_x509_tbs(issuer_key, tbs_der.as_ref(), alloc);
    if (sig_r.is_err()) return sig_r.error();

    Array<u8> cert_body(alloc);
    for (usize i = 0u; i < tbs_der.size(); ++i) cert_body.push_back(tbs_der[i]);
    for (usize i = 0u; i < sig_alg_der.size(); ++i) cert_body.push_back(sig_alg_der[i]);
    der_append_bit_string(cert_body, sig_r.value().as_ref());

    Array<u8> cert_der(alloc);
    der_append_tlv(cert_der, kAsn1TagSequence, cert_body.as_ref());
    return cert_der;
}

Result<GeneratedX509Cert> generate_self_signed_x509(
    const X509CertParams& params,
    X509KeyKind key_kind,
    u32 rsa_bits,
    Allocator* alloc) {
    auto key_r = X509PrivateKey::generate(key_kind, rsa_bits);
    if (key_r.is_err()) return key_r.error();
    const X509PrivateKey& key = key_r.value();

    auto cert_der_r = build_x509_cert_der(params, key, key, nullptr, alloc);
    if (cert_der_r.is_err()) return cert_der_r.error();

    auto pk8_der_r = key.to_pkcs8_der(alloc);
    if (pk8_der_r.is_err()) return pk8_der_r.error();

    GeneratedX509Cert out(alloc);
    out.cert_der = keel::move(cert_der_r.value());
    out.cert_pem = pem_encode("CERTIFICATE", out.cert_der.as_ref(), alloc);
    out.private_key_pkcs8_der = keel::move(pk8_der_r.value());
    out.private_key_pem = pem_encode("PRIVATE KEY", out.private_key_pkcs8_der.as_ref(), alloc);
    return out;
}

Result<Array<u8>> build_x509_csr_der(
    const X509CertParams& params,
    const X509PrivateKey& subject_key,
    Allocator* alloc) {
    if (!subject_key.valid()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    auto spki_r = subject_key.to_spki_der(alloc);
    if (spki_r.is_err()) return spki_r.error();

    const Array<u8> subject_name_der = build_x500_name_der(params, alloc);
    const Array<u8> exts_seq = build_extensions_seq_der(params, ByteRef{}, ByteRef{}, alloc);

    // PKCS#9 extensionRequest attribute inside attributes [0] IMPLICIT SET OF Attribute
    Array<u8> ext_set(alloc);
    der_append_tlv(ext_set, kAsn1TagSet, exts_seq.as_ref());
    Array<u8> attr_body(alloc);
    der_append_oid(attr_body, ByteRef(kOidPkcs9ExtReq, sizeof(kOidPkcs9ExtReq)));
    for (usize i = 0u; i < ext_set.size(); ++i) attr_body.push_back(ext_set[i]);
    Array<u8> attr_seq(alloc);
    der_append_tlv(attr_seq, kAsn1TagSequence, attr_body.as_ref());

    Array<u8> req_info_body(alloc);
    der_append_u32(req_info_body, 0u); // version v1(0)
    for (usize i = 0u; i < subject_name_der.size(); ++i) req_info_body.push_back(subject_name_der[i]);
    for (usize i = 0u; i < spki_r.value().size(); ++i) req_info_body.push_back(spki_r.value()[i]);
    der_append_tlv(req_info_body, 0xA0u, attr_seq.as_ref());

    Array<u8> req_info_der(alloc);
    der_append_tlv(req_info_der, kAsn1TagSequence, req_info_body.as_ref());

    auto sig_alg_r = encode_sig_alg_for_key(subject_key, alloc);
    if (sig_alg_r.is_err()) return sig_alg_r.error();
    auto sig_r = sign_x509_tbs(subject_key, req_info_der.as_ref(), alloc);
    if (sig_r.is_err()) return sig_r.error();

    Array<u8> csr_body(alloc);
    for (usize i = 0u; i < req_info_der.size(); ++i) csr_body.push_back(req_info_der[i]);
    for (usize i = 0u; i < sig_alg_r.value().size(); ++i) csr_body.push_back(sig_alg_r.value()[i]);
    der_append_bit_string(csr_body, sig_r.value().as_ref());

    Array<u8> csr_der(alloc);
    der_append_tlv(csr_der, kAsn1TagSequence, csr_body.as_ref());
    return csr_der;
}

Result<Array<u8>> build_x509_crl_der(
    const X509Cert& issuer_cert,
    const X509PrivateKey& issuer_key,
    ArrayRef<ByteRef> revoked_serials_be,
    i64 this_update_unix_s,
    i64 next_update_unix_s,
    Allocator* alloc) {
    if (!issuer_key.valid() || !issuer_key.matches_cert(issuer_cert)) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    auto sig_alg_r = encode_sig_alg_for_key(issuer_key, alloc);
    if (sig_alg_r.is_err()) return sig_alg_r.error();
    const Array<u8>& sig_alg_der = sig_alg_r.value();

    Array<u8> tbs_body(alloc);
    der_append_u32(tbs_body, 1u); // v2(1)
    for (usize i = 0u; i < sig_alg_der.size(); ++i) tbs_body.push_back(sig_alg_der[i]);
    for (usize i = 0u; i < issuer_cert.subject_dn_raw.size(); ++i) {
        tbs_body.push_back(issuer_cert.subject_dn_raw[i]);
    }
    der_append_x509_time(tbs_body, this_update_unix_s);
    der_append_x509_time(tbs_body, next_update_unix_s);

    if (!revoked_serials_be.empty()) {
        Array<u8> rev_list_body(alloc);
        for (usize i = 0u; i < revoked_serials_be.size(); ++i) {
            Array<u8> entry_body(alloc);
            der_append_uint_be(entry_body, revoked_serials_be[i]);
            der_append_x509_time(entry_body, this_update_unix_s);
            der_append_tlv(rev_list_body, kAsn1TagSequence, entry_body.as_ref());
        }
        der_append_tlv(tbs_body, kAsn1TagSequence, rev_list_body.as_ref());
    }

    if (issuer_cert.has_ski) {
        Array<u8> aki_body(alloc);
        der_append_tlv(aki_body, 0x80u, issuer_cert.ski_raw);
        Array<u8> aki_seq(alloc);
        der_append_tlv(aki_seq, kAsn1TagSequence, aki_body.as_ref());
        Array<u8> ext(alloc);
        der_append_oid(ext, ByteRef(kOidAuthorityKeyId, sizeof(kOidAuthorityKeyId)));
        der_append_octet_string(ext, aki_seq.as_ref());
        Array<u8> exts_seq(alloc);
        der_append_tlv(exts_seq, kAsn1TagSequence, ext.as_ref());
        Array<u8> exts_wrap(alloc);
        der_append_tlv(exts_wrap, kAsn1TagSequence, exts_seq.as_ref());
        der_append_tlv(tbs_body, 0xA0u, exts_wrap.as_ref());
    }

    Array<u8> tbs_der(alloc);
    der_append_tlv(tbs_der, kAsn1TagSequence, tbs_body.as_ref());

    auto sig_r = sign_x509_tbs(issuer_key, tbs_der.as_ref(), alloc);
    if (sig_r.is_err()) return sig_r.error();

    Array<u8> crl_body(alloc);
    for (usize i = 0u; i < tbs_der.size(); ++i) crl_body.push_back(tbs_der[i]);
    for (usize i = 0u; i < sig_alg_der.size(); ++i) crl_body.push_back(sig_alg_der[i]);
    der_append_bit_string(crl_body, sig_r.value().as_ref());

    Array<u8> crl_der(alloc);
    der_append_tlv(crl_der, kAsn1TagSequence, crl_body.as_ref());
    return crl_der;
}

} // namespace keel::crypto
