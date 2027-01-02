#pragma once

#include "keel/array.h"
#include "keel/core.h"
#include "keel/crypto/asn1.h"
#include "keel/crypto/digest.h"
#include "keel/crypto/rsa.h"
#include "keel/error.h"
#include "keel/optional.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/small_array.h"
#include "keel/static_array.h"
#include "keel/string.h"

namespace keel::crypto {

enum class X509KeyKind : u8 {
    Unknown = 0,
    EcP256  = 1,
    Ed25519 = 2,
    Rsa     = 3,
};

enum class X509SigKind : u8 {
    Unknown        = 0,
    EcdsaSha256    = 1,
    EcdsaSha384    = 2,
    EcdsaSha512    = 3,
    Ed25519        = 4,
    RsaPkcs1Sha1   = 5,
    RsaPkcs1Sha256 = 6,
    RsaPkcs1Sha384 = 7,
    RsaPkcs1Sha512 = 8,
    RsaPssSha256   = 9,
    RsaPssSha384   = 10,
    RsaPssSha512   = 11,
};

// RFC 5280 §4.2.1.3 KeyUsage bit positions inside `key_usage_byte0` (MSB = bit 0).
inline constexpr u8 kX509KeyUsageDigitalSignature = 0x80u; // bit 0
inline constexpr u8 kX509KeyUsageNonRepudiation   = 0x40u; // bit 1 (contentCommitment)
inline constexpr u8 kX509KeyUsageKeyEncipherment  = 0x20u; // bit 2
inline constexpr u8 kX509KeyUsageDataEncipherment = 0x10u; // bit 3
inline constexpr u8 kX509KeyUsageKeyAgreement     = 0x08u; // bit 4
inline constexpr u8 kX509KeyUsageKeyCertSign      = 0x04u; // bit 5
inline constexpr u8 kX509KeyUsageCrlSign          = 0x02u; // bit 6
inline constexpr u8 kX509KeyUsageEncipherOnly     = 0x01u; // bit 7

// Standard IEC 62541 Part 6 Application Instance Certificate KeyUsage mask (RSA):
inline constexpr u8 kX509KeyUsageOpcUaRsaApp =
    kX509KeyUsageDigitalSignature | kX509KeyUsageNonRepudiation |
    kX509KeyUsageKeyEncipherment | kX509KeyUsageDataEncipherment;

// Granular certificate verification outcome (maps 1-to-1 to IEC 62541 Bad_Certificate* StatusCodes).
enum class X509VerifyStatus : u8 {
    Ok                      = 0,
    ParseError              = 1,
    UntrustedRoot           = 2,
    SignatureInvalid        = 3,
    TimeNotYetValid         = 4,
    TimeExpired             = 5,
    HostnameMismatch        = 6,
    ApplicationUriMismatch  = 7,
    KeyUsageInvalid         = 8,
    ExtendedKeyUsageInvalid = 9,
    BasicConstraintsInvalid = 10,
    Revoked                 = 11,
    RevocationUnknown       = 12,
};

// ---------------------------------------------------------------------------
// Zero-copy parsed X.509v3 certificate view (slices reference `der` buffer).
// ---------------------------------------------------------------------------
struct X509Cert {
    ByteRef der_raw{};
    ByteRef tbs_raw{};
    ByteRef serial_raw{}; // Stripped unsigned magnitude (or single 0x00 byte)
    ByteRef issuer_dn_raw{};
    ByteRef subject_dn_raw{};

    StringRef common_name{};
    StringRef organization{};
    StringRef organizational_unit{};
    StringRef country{};

    i64 not_before_unix_s = 0;
    i64 not_after_unix_s = 0;

    X509KeyKind key_kind = X509KeyKind::Unknown;
    ByteRef spki_raw{};        // Full SubjectPublicKeyInfo TLV
    ByteRef spki_bits_raw{};   // Raw public key bit-string payload
    ByteRef ec_pub_raw{};      // 65-byte uncompressed 0x04||X||Y
    ByteRef ed25519_pub_raw{}; // 32-byte raw public key
    ByteRef rsa_n_raw{};       // Unsigned big-endian modulus
    ByteRef rsa_e_raw{};       // Unsigned big-endian exponent

    X509SigKind sig_kind = X509SigKind::Unknown;
    u32 rsa_pss_salt_len = 0u;
    ByteRef sig_raw{};

    bool has_basic_constraints = false;
    bool is_ca = false;
    bool has_path_len = false;
    u32 path_len = 0u;

    bool has_key_usage = false;
    u8 key_usage_byte0 = 0u;
    u8 key_usage_byte1 = 0u;

    bool has_eku = false;
    bool eku_server_auth = false;
    bool eku_client_auth = false;
    bool eku_any = false;

    bool has_san = false;
    SmallArray<StringRef, 8> san_dns{};
    SmallArray<StringRef, 4> san_uris{}; // [6] uniformResourceIdentifier (OPC UA ApplicationUri)
    SmallArray<ByteRef, 8> san_ips{};    // [7] 4-byte IPv4 or 16-byte IPv6

    bool has_ski = false;
    ByteRef ski_raw{};
    bool has_aki = false;
    ByteRef aki_key_id_raw{};
    ByteRef aki_serial_raw{};

    X509Cert() noexcept = default;
    explicit X509Cert(Allocator* alloc) noexcept
        : san_dns(alloc), san_uris(alloc), san_ips(alloc) {}

    [[nodiscard]] StaticArray<u8, 20u> sha1_thumbprint() const noexcept;
    [[nodiscard]] StaticArray<u8, 32u> sha256_thumbprint() const noexcept;
    [[nodiscard]] Result<RsaPublicKey> rsa_public_key() const noexcept;
};

// ---------------------------------------------------------------------------
// Move-only unified private key (EC P-256, Ed25519, or RSA 1024..4096).
// Securely wipes secret scalars / RSA primes on destruction and move.
// ---------------------------------------------------------------------------
struct X509PrivateKey {
    X509KeyKind kind = X509KeyKind::Unknown;
    StaticArray<u8, 32u> scalar{}; // P-256 scalar d or Ed25519 seed
    StaticArray<u8, 65u> ec_pub{}; // Uncompressed P-256 public key
    StaticArray<u8, 32u> ed_pub{}; // Ed25519 public key
    RsaPrivateKey rsa{};           // Stack-resident CRT RSA private key

    X509PrivateKey() noexcept = default;
    ~X509PrivateKey() noexcept;

    X509PrivateKey(const X509PrivateKey&) = delete;
    X509PrivateKey& operator=(const X509PrivateKey&) = delete;
    X509PrivateKey(X509PrivateKey&& other) noexcept;
    X509PrivateKey& operator=(X509PrivateKey&& other) noexcept;

    void clear() noexcept;
    [[nodiscard]] bool valid() const noexcept;
    [[nodiscard]] bool matches_cert(const X509Cert& cert) const noexcept;

    [[nodiscard]] static Result<X509PrivateKey> generate(X509KeyKind kind,
                                                         u32 rsa_bits = 2048u) noexcept;
    [[nodiscard]] static Result<X509PrivateKey> from_pkcs8_der(ByteRef der) noexcept;
    [[nodiscard]] static Result<X509PrivateKey> from_pkcs1_rsa_der(ByteRef der) noexcept;
    [[nodiscard]] static Result<X509PrivateKey> from_sec1_ec_der(ByteRef der) noexcept;
    [[nodiscard]] static Result<X509PrivateKey> from_pem(StringRef pem,
                                                         Allocator* alloc = nullptr);

    [[nodiscard]] Result<Array<u8>> to_pkcs8_der(Allocator* alloc = nullptr) const;
    [[nodiscard]] Result<String> to_pkcs8_pem(Allocator* alloc = nullptr) const;
    [[nodiscard]] Result<Array<u8>> to_spki_der(Allocator* alloc = nullptr) const;
};

// ---------------------------------------------------------------------------
// Zero-copy parsed X.509v2 Certificate Revocation List (CRL, RFC 5280 §5).
// ---------------------------------------------------------------------------
struct X509Crl {
    ByteRef der_raw{};
    ByteRef tbs_raw{};
    ByteRef issuer_dn_raw{};
    i64 this_update_unix_s = 0;
    bool has_next_update = false;
    i64 next_update_unix_s = 0;
    bool has_aki = false;
    ByteRef aki_key_id_raw{};

    X509SigKind sig_kind = X509SigKind::Unknown;
    u32 rsa_pss_salt_len = 0u;
    ByteRef sig_raw{};

    Array<ByteRef> revoked_serials{}; // Unsigned stripped magnitudes referencing `der_raw`

    X509Crl() noexcept = default;
    explicit X509Crl(Allocator* alloc) noexcept : revoked_serials(alloc) {}

    [[nodiscard]] bool is_serial_revoked(ByteRef serial_mag) const noexcept;
};

// ---------------------------------------------------------------------------
// Parsing & Signature Verification Primitives
// ---------------------------------------------------------------------------
[[nodiscard]] Result<X509Cert> parse_x509_der(ByteRef der, Allocator* alloc = nullptr);
[[nodiscard]] Result<X509Crl> parse_x509_crl_der(ByteRef der, Allocator* alloc = nullptr);

// Verifies the signature on `child` using `issuer`'s public key.
[[nodiscard]] Error verify_x509_cert_signature(const X509Cert& child,
                                               const X509Cert& issuer,
                                               bool allow_sha1 = true) noexcept;

// Verifies the signature on `crl` using `issuer`'s public key (and checks `cRLSign` KeyUsage).
[[nodiscard]] Error verify_x509_crl_signature(const X509Crl& crl,
                                              const X509Cert& issuer,
                                              bool allow_sha1 = true) noexcept;

// Checks DNS / wildcard / IPv4 / IPv6 SubjectAltName (or fallback CN) match against `host_or_ip`.
[[nodiscard]] bool verify_x509_hostname(const X509Cert& leaf, StringRef host_or_ip) noexcept;

// Checks whether `leaf.san_uris` contains an exact match for `application_uri` (IEC 62541 Part 6).
[[nodiscard]] bool verify_x509_application_uri(const X509Cert& leaf,
                                               StringRef application_uri) noexcept;

struct X509VerifyOptions {
    StringRef server_name{};             // Optional DNS / IP literal to match on leaf
    StringRef application_uri{};         // Optional OPC UA ApplicationUri to match in leaf SAN URI
    Optional<i64> now_unix_s{};          // Override wall clock; when empty, uses host wall_clock_ns()
    u8 required_leaf_key_usage = kX509KeyUsageDigitalSignature;
    bool require_server_auth_eku = false;
    bool require_client_auth_eku = false;
    bool allow_sha1_signatures = false;  // Enable for legacy industrial Basic128Rsa15 / Basic256 PLCs
    bool ignore_time_validity = false;   // Granular industrial override for RTC-skewed PLCs
    bool ignore_hostname_mismatch = false;
    bool ignore_application_uri_mismatch = false;
    bool require_crl_for_cas = false;    // When true, every CA in the path must have a valid CRL in `crls_der`
};

[[nodiscard]] X509VerifyStatus verify_x509_chain_ex(
    ArrayRef<ByteRef> peer_chain_der,
    ArrayRef<ByteRef> trust_anchors_der,
    ArrayRef<ByteRef> crls_der,
    const X509VerifyOptions& options,
    Allocator* alloc = nullptr);

// Convenience RFC 5280 chain check (used by TLS clients/servers).
[[nodiscard]] Error verify_x509_chain(
    ArrayRef<ByteRef> peer_chain_der,
    ArrayRef<ByteRef> trust_anchors_der,
    StringRef server_name,
    Optional<i64> now_unix_s = {},
    Allocator* alloc = nullptr);

// ---------------------------------------------------------------------------
// ECDSA DER <-> IEEE P1363 & TLS 1.3 Transcript Signing/Verification
// ---------------------------------------------------------------------------
[[nodiscard]] Array<u8> ecdsa_raw_to_der(const StaticArray<u8, 64u>& raw,
                                         Allocator* alloc = nullptr);
[[nodiscard]] bool ecdsa_der_to_raw(ByteRef der, StaticArray<u8, 64u>& raw_out) noexcept;

// RFC 8446 §4.2.3 signature schemes: 0x0403 (P-256), 0x0807 (Ed25519), 0x0804/0x0805/0x0806 (RSA-PSS).
[[nodiscard]] Error verify_tls_signature(const X509Cert& leaf,
                                         u16 scheme,
                                         ByteRef signed_content,
                                         ByteRef signature) noexcept;
[[nodiscard]] Result<Array<u8>> sign_tls_signature(const X509PrivateKey& key,
                                                   u16 scheme,
                                                   ByteRef signed_content,
                                                   Allocator* alloc = nullptr);

// ---------------------------------------------------------------------------
// X.509v3 Certificate, PKCS#10 CSR, and X.509v2 CRL Builders (TLS & OPC UA Part 6/12)
// ---------------------------------------------------------------------------
struct X509CertParams {
    StringRef common_name = "localhost";
    StringRef organization{};
    StringRef organizational_unit{};
    StringRef country{};

    ArrayRef<StringRef> san_dns{};
    ArrayRef<StringRef> san_uris{};    // OPC UA ApplicationUri (e.g. "urn:host:keel:opcua:client")
    ArrayRef<StringRef> san_ip_strs{}; // Textual IPv4/IPv6 literals (e.g. "127.0.0.1", "::1")

    Optional<i64> not_before_unix_s{};
    u32 validity_days = 3650u;
    bool is_ca = false;
    Optional<u32> path_len_constraint{};
    u8 key_usage_byte0 = kX509KeyUsageDigitalSignature;
    bool eku_server_auth = true;
    bool eku_client_auth = true;
    bool include_localhost_sans = false;
};

struct GeneratedX509Cert {
    Array<u8> cert_der{};
    String cert_pem{};
    Array<u8> private_key_pkcs8_der{};
    String private_key_pem{};

    GeneratedX509Cert() noexcept = default;
    explicit GeneratedX509Cert(Allocator* alloc) noexcept
        : cert_der(alloc), cert_pem(alloc), private_key_pkcs8_der(alloc), private_key_pem(alloc) {}
    ~GeneratedX509Cert() noexcept;

    GeneratedX509Cert(const GeneratedX509Cert&) = delete;
    GeneratedX509Cert& operator=(const GeneratedX509Cert&) = delete;
    GeneratedX509Cert(GeneratedX509Cert&& other) noexcept = default;
    GeneratedX509Cert& operator=(GeneratedX509Cert&& other) noexcept = default;
};

// Signs an X.509v3 certificate for `subject_key` using `issuer_key` (pass `issuer_cert == nullptr` for self-signed).
[[nodiscard]] Result<Array<u8>> build_x509_cert_der(
    const X509CertParams& params,
    const X509PrivateKey& subject_key,
    const X509PrivateKey& issuer_key,
    const X509Cert* issuer_cert = nullptr,
    Allocator* alloc = nullptr);

// Generates a fresh keypair (EC P-256, Ed25519, or RSA 2048/3072/4096) and self-signed X.509v3 certificate.
[[nodiscard]] Result<GeneratedX509Cert> generate_self_signed_x509(
    const X509CertParams& params,
    X509KeyKind key_kind = X509KeyKind::EcP256,
    u32 rsa_bits = 2048u,
    Allocator* alloc = nullptr);

// Builds a signed PKCS#10 Certificate Signing Request (CSR) DER for GDS Part 12 workflows.
[[nodiscard]] Result<Array<u8>> build_x509_csr_der(
    const X509CertParams& params,
    const X509PrivateKey& subject_key,
    Allocator* alloc = nullptr);

// Builds a signed X.509v2 CRL DER revoking `revoked_serials_be` (each an unsigned big-endian serial).
[[nodiscard]] Result<Array<u8>> build_x509_crl_der(
    const X509Cert& issuer_cert,
    const X509PrivateKey& issuer_key,
    ArrayRef<ByteRef> revoked_serials_be,
    i64 this_update_unix_s,
    i64 next_update_unix_s,
    Allocator* alloc = nullptr);

} // namespace keel::crypto
