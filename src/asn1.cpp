#include "keel/crypto/asn1.h"

namespace keel::crypto {

namespace {

[[nodiscard]] bool parse_dec_pair(const u8* p, usize& out) noexcept {
    if (p[0] < '0' || p[0] > '9' || p[1] < '0' || p[1] > '9') {
        return false;
    }
    out = as<usize>(p[0] - '0') * 10u + as<usize>(p[1] - '0');
    return true;
}

[[nodiscard]] constexpr bool is_leap_year(i64 y) noexcept {
    return (y % 4LL == 0LL) && ((y % 100LL != 0LL) || (y % 400LL == 0LL));
}

[[nodiscard]] constexpr u32 days_in_month(i64 y, u32 m) noexcept {
    constexpr u8 kDays[12] = {31u, 28u, 31u, 30u, 31u, 30u, 31u, 31u, 30u, 31u, 30u, 31u};
    if (m == 2u && is_leap_year(y)) {
        return 29u;
    }
    return (m >= 1u && m <= 12u) ? as<u32>(kDays[m - 1u]) : 0u;
}

// Howard Hinnant's civil-to-days: days since 1970-01-01.
[[nodiscard]] constexpr i64 days_from_civil(i64 y, u32 m, u32 d) noexcept {
    y -= (m <= 2u) ? 1LL : 0LL;
    const i64 era = (y >= 0LL ? y : y - 399LL) / 400LL;
    const u64 yoe = as<u64>(y - era * 400LL);
    const u64 doy = (153ULL * (m > 2u ? m - 3u : m + 9u) + 2ULL) / 5ULL + d - 1ULL;
    const u64 doe = yoe * 365ULL + yoe / 4ULL - yoe / 100ULL + doy;
    return era * 146097LL + as<i64>(doe) - 719468LL;
}

[[nodiscard]] constexpr i32 b64_char_val(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return as<i32>(c - 'A');
    if (c >= 'a' && c <= 'z') return as<i32>(c - 'a' + 26);
    if (c >= '0' && c <= '9') return as<i32>(c - '0' + 52);
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

} // namespace

bool DerCursor::next(DerTlv& out) noexcept {
    if (m_rem < 2u) {
        return false;
    }
    const u8* start = m_ptr;
    const u8 tag = m_ptr[0];
    const u8 len_b = m_ptr[1];
    usize hdr = 2u;
    usize val_len = 0u;

    if ((len_b & 0x80u) == 0u) {
        val_len = as<usize>(len_b);
    } else {
        const usize num_octs = as<usize>(len_b & 0x7Fu);
        // Reject indefinite length (num_octs == 0) and > 32-bit lengths.
        if (num_octs == 0u || num_octs > 4u || m_rem < 2u + num_octs) {
            return false;
        }
        // Reject non-minimal DER length with leading zero byte.
        if (m_ptr[2] == 0u) {
            return false;
        }
        for (usize i = 0u; i < num_octs; ++i) {
            val_len = (val_len << 8u) | as<usize>(m_ptr[2u + i]);
        }
        if (val_len < 128u) {
            return false;
        }
        hdr = 2u + num_octs;
    }
    if (hdr > m_rem || val_len > m_rem - hdr) {
        return false;
    }

    out.tag = tag;
    out.value = ByteRef(m_ptr + hdr, val_len);
    out.full = ByteRef(start, hdr + val_len);
    m_ptr += hdr + val_len;
    m_rem -= hdr + val_len;
    return true;
}

bool DerCursor::expect(u8 expected_tag, DerTlv& out) noexcept {
    DerCursor copy = *this;
    if (!copy.next(out) || out.tag != expected_tag) {
        return false;
    }
    *this = copy;
    return true;
}

bool DerCursor::next_nonneg_integer(ByteRef& magnitude_out, ByteRef* raw_value_out) noexcept {
    DerTlv tlv{};
    if (!expect(kAsn1TagInteger, tlv) || tlv.value.empty()) {
        return false;
    }
    const ByteRef v = tlv.value;
    // Negative two's-complement integer.
    if ((v[0] & 0x80u) != 0u) {
        return false;
    }
    // X.690 §8.3.2 minimal two's-complement rule: leading 0x00 is valid ONLY if
    // it is the sole byte (value 0) or the next byte has bit 7 set.
    if (v.size() > 1u && v[0] == 0x00u && (v[1] & 0x80u) == 0u) {
        return false;
    }
    if (raw_value_out != nullptr) {
        *raw_value_out = v;
    }
    if (v.size() > 1u && v[0] == 0x00u) {
        magnitude_out = v.slice(1u);
    } else {
        magnitude_out = v;
    }
    return true;
}

bool DerCursor::next_u32(u32& out) noexcept {
    ByteRef mag{};
    if (!next_nonneg_integer(mag) || mag.size() > 4u) {
        return false;
    }
    u32 val = 0u;
    for (usize i = 0u; i < mag.size(); ++i) {
        val = (val << 8u) | as<u32>(mag[i]);
    }
    out = val;
    return true;
}

bool DerCursor::next_bit_string(ByteRef& bits_out, u8& unused_bits_out) noexcept {
    DerTlv tlv{};
    if (!expect(kAsn1TagBitString, tlv) || tlv.value.empty()) {
        return false;
    }
    const u8 unused = tlv.value[0];
    if (unused > 7u) {
        return false;
    }
    const ByteRef payload = tlv.value.slice(1u);
    if (payload.empty() && unused != 0u) {
        return false;
    }
    if (!payload.empty() && unused > 0u) {
        const u8 tail_mask = as<u8>((1u << unused) - 1u);
        if ((payload[payload.size() - 1u] & tail_mask) != 0u) {
            return false;
        }
    }
    bits_out = payload;
    unused_bits_out = unused;
    return true;
}

bool asn1_parse_time(const DerTlv& tlv, i64& unix_seconds_out) noexcept {
    const u8* p = tlv.value.data();
    const usize n = tlv.value.size();
    usize year = 0u;
    usize mon = 0u;
    usize day = 0u;
    usize hour = 0u;
    usize min = 0u;
    usize sec = 0u;

    if (tlv.tag == kAsn1TagUtcTime) {
        if (n != 13u || p[12] != 'Z') {
            return false;
        }
        usize yy = 0u;
        if (!parse_dec_pair(p + 0u, yy) || !parse_dec_pair(p + 2u, mon) ||
            !parse_dec_pair(p + 4u, day) || !parse_dec_pair(p + 6u, hour) ||
            !parse_dec_pair(p + 8u, min) || !parse_dec_pair(p + 10u, sec)) {
            return false;
        }
        year = (yy >= 50u) ? (1900u + yy) : (2000u + yy);
    } else if (tlv.tag == kAsn1TagGeneralizedTime) {
        if (n != 15u || p[14] != 'Z') {
            return false;
        }
        usize yh = 0u;
        usize yl = 0u;
        if (!parse_dec_pair(p + 0u, yh) || !parse_dec_pair(p + 2u, yl) ||
            !parse_dec_pair(p + 4u, mon) || !parse_dec_pair(p + 6u, day) ||
            !parse_dec_pair(p + 8u, hour) || !parse_dec_pair(p + 10u, min) ||
            !parse_dec_pair(p + 12u, sec)) {
            return false;
        }
        year = yh * 100u + yl;
    } else {
        return false;
    }

    if (mon < 1u || mon > 12u || day < 1u || day > days_in_month(as<i64>(year), as<u32>(mon)) ||
        hour > 23u || min > 59u || sec > 59u) {
        return false;
    }

    const i64 days = days_from_civil(as<i64>(year), as<u32>(mon), as<u32>(day));
    unix_seconds_out = days * 86400LL + as<i64>(hour) * 3600LL + as<i64>(min) * 60LL + as<i64>(sec);
    return true;
}

// ============================================================================
// DER encoding helpers
// ============================================================================
void der_append_length(Array<u8>& out, usize len) {
    if (len < 128u) {
        out.push_back(as<u8>(len));
    } else if (len < 256u) {
        out.push_back(0x81u);
        out.push_back(as<u8>(len));
    } else if (len < 65536u) {
        out.push_back(0x82u);
        out.push_back(as<u8>((len >> 8u) & 0xFFu));
        out.push_back(as<u8>(len & 0xFFu));
    } else if (len < 16777216u) {
        out.push_back(0x83u);
        out.push_back(as<u8>((len >> 16u) & 0xFFu));
        out.push_back(as<u8>((len >> 8u) & 0xFFu));
        out.push_back(as<u8>(len & 0xFFu));
    } else {
        out.push_back(0x84u);
        out.push_back(as<u8>((len >> 24u) & 0xFFu));
        out.push_back(as<u8>((len >> 16u) & 0xFFu));
        out.push_back(as<u8>((len >> 8u) & 0xFFu));
        out.push_back(as<u8>(len & 0xFFu));
    }
}

void der_append_tlv(Array<u8>& out, u8 tag, ByteRef value) {
    out.push_back(tag);
    der_append_length(out, value.size());
    for (usize i = 0u; i < value.size(); ++i) {
        out.push_back(value[i]);
    }
}

void der_append_bool(Array<u8>& out, bool value) {
    const u8 b = value ? 0xFFu : 0x00u;
    der_append_tlv(out, kAsn1TagBoolean, ByteRef(&b, 1u));
}

void der_append_null(Array<u8>& out) {
    out.push_back(kAsn1TagNull);
    out.push_back(0x00u);
}

void der_append_uint_be(Array<u8>& out, ByteRef unsigned_be) {
    usize off = 0u;
    while (off + 1u < unsigned_be.size() && unsigned_be[off] == 0u) {
        ++off;
    }
    ByteRef s = unsigned_be.slice(off);
    if (s.empty()) {
        const u8 z = 0u;
        der_append_tlv(out, kAsn1TagInteger, ByteRef(&z, 1u));
        return;
    }
    const bool need_pad = (s[0] & 0x80u) != 0u;
    out.push_back(kAsn1TagInteger);
    der_append_length(out, s.size() + (need_pad ? 1u : 0u));
    if (need_pad) {
        out.push_back(0x00u);
    }
    for (usize i = 0u; i < s.size(); ++i) {
        out.push_back(s[i]);
    }
}

void der_append_u32(Array<u8>& out, u32 value) {
    const u8 be[4] = {
        as<u8>((value >> 24u) & 0xFFu),
        as<u8>((value >> 16u) & 0xFFu),
        as<u8>((value >> 8u) & 0xFFu),
        as<u8>(value & 0xFFu),
    };
    der_append_uint_be(out, ByteRef(be, 4u));
}

void der_append_bit_string(Array<u8>& out, ByteRef bytes, u8 unused_bits) {
    out.push_back(kAsn1TagBitString);
    der_append_length(out, bytes.size() + 1u);
    out.push_back(unused_bits);
    for (usize i = 0u; i < bytes.size(); ++i) {
        out.push_back(bytes[i]);
    }
}

void der_append_octet_string(Array<u8>& out, ByteRef bytes) {
    der_append_tlv(out, kAsn1TagOctetString, bytes);
}

void der_append_oid(Array<u8>& out, ByteRef oid_body) {
    der_append_tlv(out, kAsn1TagOid, oid_body);
}

void der_append_utf8_string(Array<u8>& out, StringRef str) {
    der_append_tlv(out, kAsn1TagUtf8String,
                   ByteRef(reinterpret_cast<const u8*>(str.data()), str.size()));
}

void der_append_ia5_string(Array<u8>& out, StringRef str) {
    der_append_tlv(out, kAsn1TagIa5String,
                   ByteRef(reinterpret_cast<const u8*>(str.data()), str.size()));
}

void der_append_x509_time(Array<u8>& out, i64 unix_seconds) {
    constexpr i64 kSecPerDay = 86400LL;
    i64 days = unix_seconds / kSecPerDay;
    i64 sod = unix_seconds % kSecPerDay;
    if (sod < 0LL) {
        sod += kSecPerDay;
        --days;
    }
    const i64 z = days + 719468LL;
    const i64 era = (z >= 0LL ? z : z - 146096LL) / 146097LL;
    const u64 doe = as<u64>(z - era * 146097LL);
    const u64 yoe = (doe - doe / 1460ULL + doe / 36524ULL - doe / 146096ULL) / 365ULL;
    const i64 y = as<i64>(yoe) + era * 400LL;
    const u64 doy = doe - (365ULL * yoe + yoe / 4ULL - yoe / 100ULL);
    const u64 mp = (5ULL * doy + 2ULL) / 153ULL;
    const u64 d = doy - (153ULL * mp + 2ULL) / 5ULL + 1ULL;
    const u64 m = mp + (mp < 10ULL ? 3ULL : 0ULL) - (mp >= 10ULL ? 9ULL : 0ULL);
    const i64 year = y + (m <= 2ULL ? 1LL : 0LL);

    const u32 hh = as<u32>(sod / 3600LL);
    const u32 mi = as<u32>((sod % 3600LL) / 60LL);
    const u32 ss = as<u32>(sod % 60LL);
    auto put2 = [](u8* p, u32 v) noexcept {
        p[0] = as<u8>('0' + ((v / 10u) % 10u));
        p[1] = as<u8>('0' + (v % 10u));
    };

    if (year >= 1950LL && year < 2050LL) {
        u8 buf[13] = {};
        put2(buf + 0u, as<u32>(year % 100LL));
        put2(buf + 2u, as<u32>(m));
        put2(buf + 4u, as<u32>(d));
        put2(buf + 6u, hh);
        put2(buf + 8u, mi);
        put2(buf + 10u, ss);
        buf[12] = as<u8>('Z');
        der_append_tlv(out, kAsn1TagUtcTime, ByteRef(buf, 13u));
    } else {
        const i64 clamped_year = (year < 0LL) ? 0LL : ((year > 9999LL) ? 9999LL : year);
        u8 buf[15] = {};
        put2(buf + 0u, as<u32>(clamped_year / 100LL));
        put2(buf + 2u, as<u32>(clamped_year % 100LL));
        put2(buf + 4u, as<u32>(m));
        put2(buf + 6u, as<u32>(d));
        put2(buf + 8u, hh);
        put2(buf + 10u, mi);
        put2(buf + 12u, ss);
        buf[14] = as<u8>('Z');
        der_append_tlv(out, kAsn1TagGeneralizedTime, ByteRef(buf, 15u));
    }
}

// ============================================================================
// Base64 & PEM
// ============================================================================
String base64_encode(ByteRef data, Allocator* alloc) {
    static constexpr char kAlpha[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    String out(alloc);
    if (data.empty()) {
        return out;
    }
    out.reserve(((data.size() + 2u) / 3u) * 4u);
    usize i = 0u;
    while (i + 3u <= data.size()) {
        const u32 v = (as<u32>(data[i]) << 16u) |
                      (as<u32>(data[i + 1u]) << 8u) |
                      as<u32>(data[i + 2u]);
        out.push_back(kAlpha[(v >> 18u) & 0x3Fu]);
        out.push_back(kAlpha[(v >> 12u) & 0x3Fu]);
        out.push_back(kAlpha[(v >> 6u) & 0x3Fu]);
        out.push_back(kAlpha[v & 0x3Fu]);
        i += 3u;
    }
    if (i < data.size()) {
        const u32 v0 = as<u32>(data[i]) << 16u;
        const u32 v1 = (i + 1u < data.size()) ? (as<u32>(data[i + 1u]) << 8u) : 0u;
        const u32 v = v0 | v1;
        out.push_back(kAlpha[(v >> 18u) & 0x3Fu]);
        out.push_back(kAlpha[(v >> 12u) & 0x3Fu]);
        out.push_back((i + 1u < data.size()) ? kAlpha[(v >> 6u) & 0x3Fu] : '=');
        out.push_back('=');
    }
    return out;
}

Result<Array<u8>> base64_decode(StringRef text, Allocator* alloc) {
    Array<u8> out(alloc);
    u32 accum = 0u;
    u32 bits = 0u;
    u32 pad_count = 0u;
    bool ended = false;
    for (usize i = 0u; i < text.size(); ++i) {
        const char c = text[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            continue;
        }
        if (c == '=') {
            ended = true;
            ++pad_count;
            if (pad_count > 2u) {
                return Error{ErrorCode::InvalidData, 0};
            }
            continue;
        }
        if (ended) {
            return Error{ErrorCode::InvalidData, 0};
        }
        const i32 v = b64_char_val(c);
        if (v < 0) {
            return Error{ErrorCode::InvalidData, 0};
        }
        accum = (accum << 6u) | as<u32>(v);
        bits += 6u;
        if (bits >= 8u) {
            bits -= 8u;
            out.push_back(as<u8>((accum >> bits) & 0xFFu));
        }
    }
    if (bits == 6u) {
        return Error{ErrorCode::InvalidData, 0};
    }
    if (bits > 0u && (accum & ((1u << bits) - 1u)) != 0u) {
        return Error{ErrorCode::InvalidData, 0};
    }
    if (pad_count > 0u && ((pad_count == 1u && bits != 2u) || (pad_count == 2u && bits != 4u))) {
        return Error{ErrorCode::InvalidData, 0};
    }
    return out;
}

String pem_encode(StringRef label, ByteRef der, Allocator* alloc) {
    static constexpr char kAlpha[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    String out(alloc);
    out.append("-----BEGIN ");
    out.append(label);
    out.append("-----\n");

    usize col = 0u;
    auto push_c = [&](char c) {
        out.push_back(c);
        if (++col == 64u) {
            out.push_back('\n');
            col = 0u;
        }
    };
    usize i = 0u;
    while (i + 3u <= der.size()) {
        const u32 v = (as<u32>(der[i]) << 16u) |
                      (as<u32>(der[i + 1u]) << 8u) |
                      as<u32>(der[i + 2u]);
        push_c(kAlpha[(v >> 18u) & 0x3Fu]);
        push_c(kAlpha[(v >> 12u) & 0x3Fu]);
        push_c(kAlpha[(v >> 6u) & 0x3Fu]);
        push_c(kAlpha[v & 0x3Fu]);
        i += 3u;
    }
    if (i < der.size()) {
        const u32 v0 = as<u32>(der[i]) << 16u;
        const u32 v1 = (i + 1u < der.size()) ? (as<u32>(der[i + 1u]) << 8u) : 0u;
        const u32 v = v0 | v1;
        push_c(kAlpha[(v >> 18u) & 0x3Fu]);
        push_c(kAlpha[(v >> 12u) & 0x3Fu]);
        push_c((i + 1u < der.size()) ? kAlpha[(v >> 6u) & 0x3Fu] : '=');
        push_c('=');
    }
    if (col != 0u) {
        out.push_back('\n');
    }
    out.append("-----END ");
    out.append(label);
    out.append("-----\n");
    return out;
}

Result<Array<Array<u8>>> pem_decode_blocks(StringRef pem, StringRef label, Allocator* alloc) {
    String begin_hdr(alloc);
    begin_hdr.append("-----BEGIN ");
    begin_hdr.append(label);
    begin_hdr.append("-----");

    String end_hdr(alloc);
    end_hdr.append("-----END ");
    end_hdr.append(label);
    end_hdr.append("-----");

    Array<Array<u8>> blocks(alloc);
    usize pos = 0u;
    while (pos < pem.size()) {
        const usize s = pem.find(begin_hdr.as_ref(), pos);
        if (s == kInvalidIndex) {
            break;
        }
        const usize body_start = s + begin_hdr.size();
        const usize e = pem.find(end_hdr.as_ref(), body_start);
        if (e == kInvalidIndex) {
            return Error{ErrorCode::InvalidData, 0};
        }
        auto dec = base64_decode(pem.substr(body_start, e - body_start), alloc);
        if (dec.is_err()) {
            return dec.error();
        }
        blocks.push_back(keel::move(dec.value()));
        pos = e + end_hdr.size();
    }
    return blocks;
}

Result<Array<u8>> pem_decode_first(StringRef pem, StringRef label, Allocator* alloc) {
    auto blocks = pem_decode_blocks(pem, label, alloc);
    if (blocks.is_err()) {
        return blocks.error();
    }
    if (blocks.value().empty()) {
        return Error{ErrorCode::NotFound, 0};
    }
    Array<u8> first = keel::move(blocks.value()[0]);
    for (usize i = 1u; i < blocks.value().size(); ++i) {
        // Securely wipe any additional trailing blocks in case this was a private key file.
        for (usize j = 0u; j < blocks.value()[i].size(); ++j) {
            blocks.value()[i][j] = 0u;
        }
    }
    return first;
}

} // namespace keel::crypto
