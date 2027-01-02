#pragma once

#include "keel/array.h"
#include "keel/core.h"
#include "keel/error.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/string.h"

namespace keel::crypto {

// Standard ASN.1 DER tags
inline constexpr u8 kAsn1TagBoolean          = 0x01u;
inline constexpr u8 kAsn1TagInteger          = 0x02u;
inline constexpr u8 kAsn1TagBitString        = 0x03u;
inline constexpr u8 kAsn1TagOctetString      = 0x04u;
inline constexpr u8 kAsn1TagNull             = 0x05u;
inline constexpr u8 kAsn1TagOid              = 0x06u;
inline constexpr u8 kAsn1TagUtf8String       = 0x0Cu;
inline constexpr u8 kAsn1TagPrintableString  = 0x13u;
inline constexpr u8 kAsn1TagIa5String        = 0x16u;
inline constexpr u8 kAsn1TagUtcTime          = 0x17u;
inline constexpr u8 kAsn1TagGeneralizedTime  = 0x18u;
inline constexpr u8 kAsn1TagSequence         = 0x30u;
inline constexpr u8 kAsn1TagSet              = 0x31u;

struct DerTlv {
    u8 tag = 0u;
    ByteRef value{}; // Value octets only
    ByteRef full{};  // Tag + Length + Value octets
};

// ---------------------------------------------------------------------------
// Strict canonical ASN.1 DER reader (zero allocations, zero-copy views).
// Rejects indefinite lengths, non-minimal length encodings, and truncated TLVs.
// ---------------------------------------------------------------------------
class DerCursor {
public:
    constexpr DerCursor() noexcept = default;
    explicit constexpr DerCursor(ByteRef bytes) noexcept
        : m_ptr(bytes.data()), m_rem(bytes.size()) {}

    [[nodiscard]] constexpr bool empty() const noexcept { return m_rem == 0u; }
    [[nodiscard]] constexpr usize remaining() const noexcept { return m_rem; }
    [[nodiscard]] constexpr ByteRef remaining_bytes() const noexcept { return ByteRef(m_ptr, m_rem); }
    [[nodiscard]] constexpr u8 peek_tag() const noexcept { return m_rem > 0u ? m_ptr[0] : 0u; }

    [[nodiscard]] bool next(DerTlv& out) noexcept;
    [[nodiscard]] bool expect(u8 expected_tag, DerTlv& out) noexcept;

    // Strict X.690 §8.3 INTEGER check (rejects empty value and redundant leading 0x00 / 0xFF sign bytes).
    // Returns unsigned magnitude slice (with any single positive sign-padding 0x00 stripped) if non-negative.
    [[nodiscard]] bool next_nonneg_integer(ByteRef& magnitude_out, ByteRef* raw_value_out = nullptr) noexcept;
    [[nodiscard]] bool next_u32(u32& out) noexcept;

    // Strict BIT STRING: validates unused_bits in [0, 7] and ensures unused trailing bits are zero.
    [[nodiscard]] bool next_bit_string(ByteRef& bits_out, u8& unused_bits_out) noexcept;

private:
    const u8* m_ptr = nullptr;
    usize m_rem = 0u;
};

// Parses ASN.1 UTCTime (0x17) or GeneralizedTime (0x18) into Unix epoch seconds (UTC).
[[nodiscard]] bool asn1_parse_time(const DerTlv& tlv, i64& unix_seconds_out) noexcept;

// ---------------------------------------------------------------------------
// ASN.1 DER encoding helpers
// ---------------------------------------------------------------------------
void der_append_length(Array<u8>& out, usize len);
void der_append_tlv(Array<u8>& out, u8 tag, ByteRef value);
void der_append_bool(Array<u8>& out, bool value);
void der_append_null(Array<u8>& out);
void der_append_uint_be(Array<u8>& out, ByteRef unsigned_be);
void der_append_u32(Array<u8>& out, u32 value);
void der_append_bit_string(Array<u8>& out, ByteRef bytes, u8 unused_bits = 0u);
void der_append_octet_string(Array<u8>& out, ByteRef bytes);
void der_append_oid(Array<u8>& out, ByteRef oid_body);
void der_append_utf8_string(Array<u8>& out, StringRef str);
void der_append_ia5_string(Array<u8>& out, StringRef str);
// RFC 5280 §4.1.2.5: encodes UTCTime for years [1950, 2049], GeneralizedTime otherwise.
void der_append_x509_time(Array<u8>& out, i64 unix_seconds);

// ---------------------------------------------------------------------------
// RFC 4648 Base64 & RFC 7468 PEM helpers
// ---------------------------------------------------------------------------
[[nodiscard]] String base64_encode(ByteRef data, Allocator* alloc = nullptr);
[[nodiscard]] Result<Array<u8>> base64_decode(StringRef text, Allocator* alloc = nullptr);

[[nodiscard]] String pem_encode(StringRef label, ByteRef der, Allocator* alloc = nullptr);
[[nodiscard]] Result<Array<Array<u8>>> pem_decode_blocks(StringRef pem,
                                                         StringRef label,
                                                         Allocator* alloc = nullptr);
[[nodiscard]] Result<Array<u8>> pem_decode_first(StringRef pem,
                                                 StringRef label,
                                                 Allocator* alloc = nullptr);

} // namespace keel::crypto
