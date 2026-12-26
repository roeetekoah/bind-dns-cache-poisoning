#ifndef DNS_PROTOCOL_H
#define DNS_PROTOCOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dns_constants.h"

typedef struct {
    uint8_t owner[DNS_NAME_WIRE_MAX];
    size_t owner_len;
    uint16_t type;
    uint16_t rr_class;
    uint32_t ttl;
    uint16_t rdata_length;
    size_t rdata_offset;
} DnsResourceRecord;

/* Sentinel for DnsRrSpec.owner: emit a compression pointer to the question name (0xC00C). */
#define DNS_OWNER_QUESTION ((const char *)0)

/* One resource record to include in a built response. */
typedef struct {
    const char *owner;      /* dotted name, or DNS_OWNER_QUESTION for a pointer to offset 12 */
    uint16_t type;
    uint16_t rr_class;
    uint32_t ttl;
    const uint8_t *rdata;   /* wire-format RDATA */
    uint16_t rdata_length;
} DnsRrSpec;

/* Integer serialization */
uint16_t read_u16(const uint8_t *bytes);
uint32_t read_u32(const uint8_t *bytes);
void write_u16(uint8_t *bytes, uint16_t value);

/* DNS names */
int encode_name(const char *text, uint8_t out[static DNS_NAME_WIRE_MAX]);
bool read_name(const uint8_t *packet, size_t length, size_t *offset, uint8_t out[static DNS_NAME_WIRE_MAX], size_t *written);
bool wire_equal(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len);

/* Resource records */
int parse_dns_record(const uint8_t *packet, size_t length, size_t *offset, DnsResourceRecord *rr);

/*
 * Build a DNS response: echo the question, set the given flags verbatim, and
 * append the given answer and authority records. No additional section, no
 * compression except when a spec's owner is DNS_OWNER_QUESTION (emits 0xC00C).
 * Returns 0 on success, -1 on failure.
 */
int build_response(const char *question_name, uint16_t question_type, uint16_t txid, uint16_t flags, const DnsRrSpec *answers, size_t answer_count, const DnsRrSpec *authority, size_t authority_count, uint8_t *response, size_t capacity, size_t *response_length);

/* Convenience: one A answer, AA=1, RD=0. */
int build_a_response(const char *hostname, uint16_t txid, const uint8_t address[4], uint32_t ttl, uint8_t *response, size_t capacity, size_t *response_length);

/* Convenience: NS referral, zero answers, one NS record in authority, AA=0. */
int build_ns_referral(const char *question_name, const char *zone_name, const char *ns_name, uint16_t txid, uint32_t ttl, uint8_t *response, size_t capacity, size_t *response_length);

#endif