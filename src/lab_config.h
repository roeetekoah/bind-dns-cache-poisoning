#ifndef LAB_CONFIG_H
#define LAB_CONFIG_H

#include <stdbool.h>
#include <stdint.h>
#include <libnet.h>
#include <netinet/in.h>

#include "dns_constants.h"
#include "prng_analysis.h"

/* Resolver configuration */
#define LAB_DOMAIN_SUFFIX "cybercourse.example.com"

#ifndef RESOLVER_IP
#define RESOLVER_IP htonl(UINT32_C(0xC0A801CB))
#endif

#ifndef RESOLVER_PORT
#define RESOLVER_PORT 53
#endif

/* Lab configuration */
#define RRSET_NAME "leak.attacker.cybercourse.example.com"
#define RRSET_COUNT 24
#define PACKET_CAP 2048
#define TIMEOUT_MS 2500
#define OVERALL_TIMEOUT_MS 30000
#define NS_REF_TTL UINT32_C(604800)

/* Keep original observations (20) */
#define OBSERVATIONS 20
#define MAX_SYNC_OBSERVATIONS 1   /* Exactly 1 sync observation */
#define SPOOF_DELAY_US 100000     /* 100ms delay for socket readiness */

/* victim-ns address 192.168.1.205 */
#define VICTIM_NS_IP htonl(UINT32_C(0xC0A801CD))

#define LAB_EXPECTED_IP_UINT32 UINT32_C(0xC0A80142)
static const uint8_t LAB_EXPECTED_IP_BYTES[4] = {192, 168, 1, 66};

/* In-flight reply stash */
typedef struct {
    bool valid;
    uint16_t id;
    uint8_t packet[PACKET_CAP];
    size_t length;
} StashedReply;

typedef struct {
    StashedReply stash[2];
} ReplyCache;

typedef struct {
    int fd;
    int64_t deadline;
    uint16_t next_id;  
    char zone[DNS_NAME_CAP];
    char target[DNS_NAME_CAP];
    uint32_t state[XOSHIRO_STATE_WORDS];
    uint16_t predicted_port;
    uint16_t predicted_txid;
    libnet_t *net;
    ReplyCache replies;
} LabContext;

#endif