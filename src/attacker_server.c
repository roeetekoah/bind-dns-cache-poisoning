//Authoritative server for attacker.cybercourse.example.com. Handles leak RRsets and target poisoning.
#define _POSIX_C_SOURCE 200809L

#include "dns_protocol.h"
#include "dns_constants.h"
#include "lab_config.h"

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef DNS_PORT
#define DNS_PORT 53
#endif

#define RECV_CAP 2048
#define RESPONSE_CAP 512
#define RRSET_COUNT_LOCAL 24

#define ZONE_NAME  "attacker.cybercourse.example.com"
#define NS_NAME    "ns.attacker.cybercourse.example.com"
#define LEAK_NAME  "leak.attacker.cybercourse.example.com"
#define HOSTMASTER "hostmaster.attacker.cybercourse.example.com"

/* Runtime target derived from TARGET_LABEL and TARGET_ZONE. */
static char g_target_name[DNS_NAME_CAP];

/* Encoded wire-format RDATA for NS and SOA, built once at startup. */
static uint8_t g_ns_wire[DNS_NAME_WIRE_MAX];
static uint16_t g_ns_wire_len;
static uint8_t g_soa_wire[DNS_NAME_WIRE_MAX + DNS_SOA_NUMERIC_SIZE];
static uint16_t g_soa_wire_len;

/**
 * Populate g_target_name from TARGET_LABEL and TARGET_ZONE, lowercased.
 * Returns 0 on success, -1 if either variable is missing or the name is too long.
 */
static int load_target_name(void) {
    const char *label = getenv("TARGET_LABEL");
    const char *zone  = getenv("TARGET_ZONE");
    if (label == NULL || zone == NULL) return -1;

    int n = snprintf(g_target_name, sizeof g_target_name, "%s.%s." LAB_DOMAIN_SUFFIX, label, zone);
    if (n < 0 || (size_t)n >= sizeof g_target_name) return -1;

    for (size_t i = 0; g_target_name[i] != '\0'; i++) {
        if (g_target_name[i] >= 'A' && g_target_name[i] <= 'Z') {
            g_target_name[i] = (char)(g_target_name[i] + ('a' - 'A'));
        }
    }
    return 0;
}

/**
 * Encode the fixed NS and SOA RDATA once at startup.
 * SOA RDATA = MNAME (NS_NAME) + RNAME (HOSTMASTER) + 5 x uint32.
 * Returns 0 on success, -1 on failure.
 */
static int initialize_static_wire(void) {
    int n = encode_name(NS_NAME, g_ns_wire);
    if (n < 0) return -1;
    g_ns_wire_len = (uint16_t)n;

    int m = encode_name(NS_NAME, g_soa_wire);
    if (m < 0) return -1;
    size_t off = (size_t)m;

    int r = encode_name(HOSTMASTER, g_soa_wire + off);
    if (r < 0) return -1;
    off += (size_t)r;

    if (off + DNS_SOA_NUMERIC_SIZE > sizeof g_soa_wire) return -1;
    static const uint32_t soa_numeric[5] = {1u, 3600u, 900u, 86400u, 60u};
    for (size_t i = 0; i < 5; i++) {
        g_soa_wire[off++] = (uint8_t)(soa_numeric[i] >> 24);
        g_soa_wire[off++] = (uint8_t)(soa_numeric[i] >> 16);
        g_soa_wire[off++] = (uint8_t)(soa_numeric[i] >> 8);
        g_soa_wire[off++] = (uint8_t)soa_numeric[i];
    }
    g_soa_wire_len = (uint16_t)off;
    return 0;
}

/**
 * Return true if `name` equals ZONE_NAME or is a subdomain of it.
 * Both strings are dotted lowercase names.
 */
static bool in_zone(const char *name) {
    size_t a = strlen(name), b = strlen(ZONE_NAME);
    if (a == b && strcmp(name, ZONE_NAME) == 0) return true;
    if (a > b && name[a - b - 1] == '.' && strcmp(name + a - b, ZONE_NAME) == 0) return true;
    return false;
}

/**
 * Decode a wire-format DNS name into a dotted lowercase string.
 * Returns 0 on success, -1 on failure.
 */
static int dotted_name(const uint8_t *wire, size_t wire_len, char *out, size_t capacity) {
    size_t written = 0;
    for (size_t i = 0; i < wire_len; ) {
        uint8_t label = wire[i++];
        if (label == 0) break;
        if (written > 0) {
            if (written + 1 >= capacity) return -1;
            out[written++] = '.';
        }
        if (written + label >= capacity) return -1;
        memcpy(out + written, wire + i, label);
        written += label;
        i += label;
    }
    if (written >= capacity) return -1;
    out[written] = '\0';
    return 0;
}

/**
 * Build the authoritative response for a single-question query.
 * Returns 0 on success, -1 on failure.
 */
static int respond(const uint8_t *request, size_t length, uint8_t *response, size_t capacity, size_t *response_length) {
    if (length < DNS_HEADER_SIZE) return -1;
    if ((read_u16(request + DNS_FLAGS_OFFSET) & DNS_FLAG_RESPONSE) != 0) return -1;
    if (read_u16(request + DNS_QUESTION_COUNT_OFFSET) != 1) return -1;

    uint16_t txid   = read_u16(request + DNS_ID_OFFSET);
    uint16_t rd_bit = (uint16_t)(read_u16(request + DNS_FLAGS_OFFSET) & DNS_FLAG_RECURSION_DESIRED);

    size_t pos = DNS_HEADER_SIZE;
    uint8_t qname_wire[DNS_NAME_WIRE_MAX];
    size_t qname_wire_len = 0;
    if (!read_name(request, length, &pos, qname_wire, &qname_wire_len)) return -1;
    if (length - pos < DNS_QUESTION_FIELDS_SIZE) return -1;
    uint16_t qtype  = read_u16(request + pos);
    uint16_t qclass = read_u16(request + pos + DNS_QUESTION_CLASS_OFFSET);

    char qname[DNS_NAME_CAP];
    if (dotted_name(qname_wire, qname_wire_len, qname, sizeof qname) != 0) return -1;

    if (qclass != DNS_CLASS_IN) {
        uint16_t flags = (uint16_t)(DNS_FLAG_RESPONSE | rd_bit | 4u);

        if (build_response(qname, qtype, txid, flags, NULL, 0, NULL, 0, response, capacity, response_length) != 0) return -1;

        size_t class_offset = DNS_HEADER_SIZE + qname_wire_len + DNS_QUESTION_CLASS_OFFSET;
        if (class_offset + sizeof(uint16_t) > *response_length) return -1;

        write_u16(response + class_offset, qclass);
        return 0;
    }
    
    bool is_target = strcmp(qname, g_target_name) == 0;
    bool is_target_suffix = false;
    size_t qlen = strlen(qname);
    size_t tlen = strlen(g_target_name);
    if (qlen > tlen && qname[qlen - tlen - 1] == '.' && strcmp(qname + qlen - tlen, g_target_name) == 0) {
        is_target_suffix = true;
    }

    if (!in_zone(qname) && !is_target && !is_target_suffix) {
        return build_response(qname, qtype, txid, (uint16_t)(0x8000u | rd_bit | 5u), NULL, 0, NULL, 0, response, capacity, response_length);
    }
    bool is_leak    = strcmp(qname, LEAK_NAME)     == 0;
    bool is_ns_glue = strcmp(qname, NS_NAME)       == 0;
    bool is_apex    = strcmp(qname, ZONE_NAME)     == 0;

    uint16_t flags = (uint16_t)(0x8400u | rd_bit);

    if (qtype == DNS_TYPE_A && is_leak) {
        static uint8_t leak_ips[RRSET_COUNT_LOCAL][4];
        static DnsRrSpec leak_specs[RRSET_COUNT_LOCAL];
        for (size_t i = 0; i < RRSET_COUNT_LOCAL; i++) {
            leak_ips[i][0] = 198; leak_ips[i][1] = 51; leak_ips[i][2] = 100; leak_ips[i][3] = (uint8_t)(i + 1);
            leak_specs[i] = (DnsRrSpec){
                .owner = DNS_OWNER_QUESTION,
                .type = DNS_TYPE_A,
                .rr_class = DNS_CLASS_IN,
                .ttl = 60,
                .rdata = leak_ips[i],
                .rdata_length = DNS_IPV4_SIZE
            };
        }
        return build_response(qname, qtype, txid, flags, leak_specs, RRSET_COUNT_LOCAL, NULL, 0, response, capacity, response_length);
    }

    DnsRrSpec answer[1];
    DnsRrSpec authority[1];
    size_t answer_count = 0;
    size_t authority_count = 0;
    uint8_t ip4[4];

    if (qtype == DNS_TYPE_A && is_target) {
        memcpy(ip4, LAB_EXPECTED_IP_BYTES, DNS_IPV4_SIZE);
        answer[0] = (DnsRrSpec){.owner = DNS_OWNER_QUESTION, .type = DNS_TYPE_A, .rr_class = DNS_CLASS_IN, .ttl = 60, .rdata = ip4, .rdata_length = DNS_IPV4_SIZE};
        answer_count = 1;
    } else if (qtype == DNS_TYPE_A && is_ns_glue) {
        ip4[0] = 192; ip4[1] = 168; ip4[2] = 1; ip4[3] = 201;
        answer[0] = (DnsRrSpec){.owner = DNS_OWNER_QUESTION, .type = DNS_TYPE_A, .rr_class = DNS_CLASS_IN, .ttl = 60, .rdata = ip4, .rdata_length = DNS_IPV4_SIZE};
        answer_count = 1;
    } else if (qtype == DNS_TYPE_NS && is_apex) {
        answer[0] = (DnsRrSpec){.owner = DNS_OWNER_QUESTION, .type = DNS_TYPE_NS, .rr_class = DNS_CLASS_IN, .ttl = 60, .rdata = g_ns_wire, .rdata_length = g_ns_wire_len};
        answer_count = 1;
    } else if (qtype == DNS_TYPE_SOA && is_apex) {
        answer[0] = (DnsRrSpec){.owner = DNS_OWNER_QUESTION, .type = DNS_TYPE_SOA, .rr_class = DNS_CLASS_IN, .ttl = 60, .rdata = g_soa_wire, .rdata_length = g_soa_wire_len};
        answer_count = 1;
    } else {
        const char *soa_owner = in_zone(qname) ? ZONE_NAME : g_target_name;
        authority[0] = (DnsRrSpec){.owner = soa_owner, .type = DNS_TYPE_SOA, .rr_class = DNS_CLASS_IN, .ttl = 60, .rdata = g_soa_wire, .rdata_length = g_soa_wire_len};
        authority_count = 1;
    }

    return build_response(qname, qtype, txid, flags, answer, answer_count, authority, authority_count, response, capacity, response_length);
}

/**
 * Server entry point: bind UDP/53 and serve requests forever.
 */
int main(void) {
    if (load_target_name() != 0) return 1;
    if (initialize_static_wire() != 0) return 1;

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) return 1;

    struct sockaddr_in bind_address = {0};
    bind_address.sin_family = AF_INET;
    bind_address.sin_port = htons(DNS_PORT);
    bind_address.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(sock, (const struct sockaddr *)&bind_address, sizeof bind_address) != 0) {
        close(sock);
        return 1;
    }

    for (;;) {
        uint8_t request[RECV_CAP];
        uint8_t response[RESPONSE_CAP];
        struct sockaddr_in peer = {0};
        struct iovec iov = {.iov_base = request, .iov_len = sizeof request};
        struct msghdr msg = {0};
        msg.msg_name = &peer;
        msg.msg_namelen = sizeof peer;
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;

        ssize_t length = recvmsg(sock, &msg, 0);
        if (length < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if ((msg.msg_flags & MSG_TRUNC) != 0) continue;

        size_t response_length = 0;
        if (respond(request, (size_t)length, response, sizeof response, &response_length) != 0) continue;

        if (sendto(sock, response, response_length, 0, (const struct sockaddr *)&peer, msg.msg_namelen) != (ssize_t)response_length) break;
    }

    close(sock);
    return 0;
}