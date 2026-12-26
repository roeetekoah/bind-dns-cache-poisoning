#include "dns_protocol.h"

#include <string.h>

/* ------------ Strings and Labels ------------ */
static uint8_t lower_ascii(uint8_t character) {
    if (character >= 'A' && character <= 'Z') {
        return (uint8_t)(character + ('a' - 'A'));
    }
    return character;
}

/* ------------ DNS protocol: wire format and validation ------------ */
uint16_t read_u16(const uint8_t *bytes) {
    return ((uint16_t)bytes[0] << 8) | bytes[1];
}

uint32_t read_u32(const uint8_t *bytes) {
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) | ((uint32_t)bytes[2] << 8) | bytes[3];
}

void write_u16(uint8_t *bytes, uint16_t value) {
    bytes[0] = (uint8_t)(value >> 8);
    bytes[1] = (uint8_t)value;
}

bool wire_equal(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len) {
    if (a_len != b_len) return false;
    for (size_t i = 0; i < a_len; i++) {
        if (lower_ascii(a[i]) != lower_ascii(b[i])) return false;
    }
    return true;
}

/**
 * Encode a dotted DNS name into uncompressed wire format.
 * Returns the encoded length, or -1 for an invalid name.
 * Requires a DNS_NAME_WIRE_MAX-byte output buffer.
 */
int encode_name(const char *text, uint8_t out[static DNS_NAME_WIRE_MAX]) {
    size_t used = 0;

    while (*text) {
        const char *dot = strchr(text, '.');
        size_t length = dot ? (size_t)(dot - text) : strlen(text);

        if (length == 0 || length > DNS_LABEL_MAX) return -1;
        if (used + length + 2 > DNS_NAME_WIRE_MAX) return -1;

        out[used++] = (uint8_t)length;
        memcpy(out + used, text, length);
        used += length;

        if (!dot) break;
        text = dot + 1;
    }

    out[used++] = 0;
    return (int)used;
}

/**
 * Decode a possibly compressed DNS name into uncompressed wire format.
 * Advances *offset and sets *written to the decoded length.
 * Returns false for malformed or truncated names.
 */
bool read_name(const uint8_t *packet, size_t length, size_t *offset, uint8_t out[static DNS_NAME_WIRE_MAX], size_t *written) {
    size_t pos = *offset;
    size_t resume = 0;
    size_t used = 0;

    while (pos < length) {
        uint8_t label = packet[pos];

        if ((label & DNS_POINTER_MASK) == DNS_POINTER_MASK) {
            if (length - pos < 2) return false;

            size_t target = ((size_t)(label & DNS_POINTER_OFFSET_MASK) << 8) | packet[pos + 1];
            if (target >= pos) return false;

            if (resume == 0) resume = pos + 2;
            pos = target;
            continue;
        }

        if ((label & DNS_POINTER_MASK) != 0) return false;

        if (label == 0) {
            out[used++] = 0;
            *written = used;
            *offset = resume ? resume : pos + 1;
            return true;
        }

        size_t bytes = (size_t)label + 1;
        if (bytes > length - pos || used + bytes >= DNS_NAME_WIRE_MAX) return false;

        memcpy(out + used, packet + pos, bytes);
        used += bytes;
        pos += bytes;
    }

    return false;
}

/**
 * Parse a DNS resource record, including its owner name and metadata.
 * Advances the offset past its RDATA; returns 0 or -1 on failure.
 */
int parse_dns_record(const uint8_t *packet, size_t length, size_t *offset, DnsResourceRecord *rr) {
    size_t pos = *offset;

    if (!read_name(packet, length, &pos, rr->owner, &rr->owner_len)) return -1;
    if (length - pos < DNS_RR_FIELDS_SIZE) return -1;

    rr->type = read_u16(packet + pos);
    rr->rr_class = read_u16(packet + pos + DNS_RR_CLASS_OFFSET);
    rr->ttl = read_u32(packet + pos + DNS_RR_TTL_OFFSET);
    rr->rdata_length = read_u16(packet + pos + DNS_RR_RDLENGTH_OFFSET);

    size_t rdata_start = pos + DNS_RR_FIELDS_SIZE;
    if (rr->rdata_length > length - rdata_start) return -1;

    rr->rdata_offset = rdata_start;
    *offset = rdata_start + rr->rdata_length;
    return 0;
}

/* ------------ Response construction ------------ */

/**
 * Wire length of a record's owner field, as emitted by build_dns_record.
 * DNS_OWNER_QUESTION contributes 2 bytes (a compression pointer); any other
 * name contributes its encoded length.
 * Returns 0 on success, -1 on failure.
 */
static int owner_wire_length(const char *owner, size_t *out) {
    if (owner == DNS_OWNER_QUESTION) {
        *out = 2;
        return 0;
    }
    uint8_t tmp[DNS_NAME_WIRE_MAX];
    int n = encode_name(owner, tmp);
    if (n < 0) return -1;
    *out = (size_t)n;
    return 0;
}

/**
 * Append one resource record (owner, type, class, TTL, RDLENGTH, RDATA) to
 * `buffer` at `*offset`. If owner is DNS_OWNER_QUESTION, writes 0xC0 0x0C.
 * Returns 0 on success, -1 on failure (including buffer overflow).
 */
static int build_dns_record(uint8_t *buffer, size_t capacity, size_t *offset, const DnsRrSpec *rr) {
    if (rr == NULL || rr->rdata == NULL) return -1;

    size_t pos = *offset;

    if (rr->owner == DNS_OWNER_QUESTION) {
        if (capacity - pos < 2) return -1;
        buffer[pos++] = (uint8_t)DNS_POINTER_MASK;
        buffer[pos++] = 0x0C;
    } else {
        uint8_t owner[DNS_NAME_WIRE_MAX];
        int n = encode_name(rr->owner, owner);
        if (n < 0) return -1;
        if ((size_t)n > capacity - pos) return -1;
        memcpy(buffer + pos, owner, (size_t)n);
        pos += (size_t)n;
    }

    if (capacity - pos < DNS_RR_FIELDS_SIZE) return -1;

    write_u16(buffer + pos, rr->type);             pos += 2;
    write_u16(buffer + pos, rr->rr_class);         pos += 2;
    buffer[pos++] = (uint8_t)(rr->ttl >> 24);
    buffer[pos++] = (uint8_t)(rr->ttl >> 16);
    buffer[pos++] = (uint8_t)(rr->ttl >> 8);
    buffer[pos++] = (uint8_t)rr->ttl;
    write_u16(buffer + pos, rr->rdata_length);     pos += 2;

    if (rr->rdata_length > capacity - pos) return -1;
    memcpy(buffer + pos, rr->rdata, rr->rdata_length);
    pos += rr->rdata_length;

    *offset = pos;
    return 0;
}

/**
 * Build a DNS response: echo the question, set the given flags verbatim, and
 * append the given answer and authority records. No additional section.
 * Returns 0 on success, -1 on failure.
 */
int build_response(const char *question_name, uint16_t question_type, uint16_t txid, uint16_t flags, const DnsRrSpec *answers, size_t answer_count, const DnsRrSpec *authority, size_t authority_count, uint8_t *response, size_t capacity, size_t *response_length) {
    if (question_name == NULL || response == NULL || response_length == NULL) return -1;
    if (answer_count > 0 && answers == NULL) return -1;
    if (authority_count > 0 && authority == NULL) return -1;

    uint8_t qname[DNS_NAME_WIRE_MAX];
    int qlen = encode_name(question_name, qname);
    if (qlen < 0) return -1;

    size_t need = DNS_HEADER_SIZE + (size_t)qlen + DNS_QUESTION_FIELDS_SIZE;

    for (size_t i = 0; i < answer_count; i++) {
        size_t owner_len = 0;
        if (owner_wire_length(answers[i].owner, &owner_len) != 0) return -1;
        need += owner_len + DNS_RR_FIELDS_SIZE + answers[i].rdata_length;
    }
    for (size_t i = 0; i < authority_count; i++) {
        size_t owner_len = 0;
        if (owner_wire_length(authority[i].owner, &owner_len) != 0) return -1;
        need += owner_len + DNS_RR_FIELDS_SIZE + authority[i].rdata_length;
    }

    if (need > capacity) return -1;

    write_u16(response + DNS_ID_OFFSET, txid);
    write_u16(response + DNS_FLAGS_OFFSET, flags);
    write_u16(response + DNS_QUESTION_COUNT_OFFSET, 1);
    write_u16(response + DNS_ANSWER_COUNT_OFFSET, (uint16_t)answer_count);
    write_u16(response + DNS_AUTHORITY_COUNT_OFFSET, (uint16_t)authority_count);
    write_u16(response + DNS_ADDITIONAL_COUNT_OFFSET, 0);

    size_t off = DNS_HEADER_SIZE;
    memcpy(response + off, qname, (size_t)qlen);
    off += (size_t)qlen;
    write_u16(response + off, question_type);
    off += 2;
    write_u16(response + off, DNS_CLASS_IN);
    off += 2;

    for (size_t i = 0; i < answer_count; i++) {
        if (build_dns_record(response, capacity, &off, &answers[i]) != 0) return -1;
    }
    for (size_t i = 0; i < authority_count; i++) {
        if (build_dns_record(response, capacity, &off, &authority[i]) != 0) return -1;
    }

    *response_length = off;
    return 0;
}

/**
 * wrapper: one A record answer, AA=1, RD=0.
 * Returns 0 on success, -1 on failure.
 */
int build_a_response(const char *hostname, uint16_t txid, const uint8_t address[4], uint32_t ttl, uint8_t *response, size_t capacity, size_t *response_length) {
    if (address == NULL) return -1;

    DnsRrSpec answer[1] = {{
        .owner = DNS_OWNER_QUESTION,
        .type = DNS_TYPE_A,
        .rr_class = DNS_CLASS_IN,
        .ttl = ttl,
        .rdata = address,
        .rdata_length = DNS_IPV4_SIZE
    }};
    return build_response(hostname, DNS_TYPE_A, txid, UINT16_C(0x8400), answer, 1, NULL, 0, response, capacity, response_length);
}

/**
 * wrapper: NS referral. Zero answers, one NS record in authority
 * delegating zone_name to ns_name, AA=0, RD=0, QR=1.
 * Returns 0 on success, -1 on failure.
 */
int build_ns_referral(const char *question_name, const char *zone_name, const char *ns_name, uint16_t txid, uint32_t ttl, uint8_t *response, size_t capacity, size_t *response_length) {
    if (zone_name == NULL || ns_name == NULL) return -1;

    uint8_t ns_wire[DNS_NAME_WIRE_MAX];
    int ns_len = encode_name(ns_name, ns_wire);
    if (ns_len < 0) return -1;

    DnsRrSpec authority[1] = {{
        .owner = zone_name,
        .type = DNS_TYPE_NS,
        .rr_class = DNS_CLASS_IN,
        .ttl = ttl,
        .rdata = ns_wire,
        .rdata_length = (uint16_t)ns_len
    }};
    return build_response(question_name, DNS_TYPE_A, txid, UINT16_C(0x8000), NULL, 0, authority, 1, response, capacity, response_length);
}