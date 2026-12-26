#ifndef DNS_COMMUNICATION_H
#define DNS_COMMUNICATION_H

#include <stddef.h>
#include <stdint.h>
#include <libnet.h>
#include <netinet/in.h>

int64_t monotonic_ms(void);
int send_question(int fd, const char *name, uint16_t type, uint16_t id);
int receive_datagram(int fd, int64_t limit, uint8_t *packet, size_t capacity, size_t *length);
int receive_reply(int fd, uint16_t id, int64_t limit, uint8_t *packet, size_t capacity, size_t *length);

int send_raw_dns_response(libnet_t *net, uint32_t src_ip, uint16_t src_port, uint32_t dst_ip, uint16_t dst_port, const uint8_t *response, size_t response_length);

#endif