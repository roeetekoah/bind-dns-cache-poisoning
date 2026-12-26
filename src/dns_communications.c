#define _POSIX_C_SOURCE 200809L

#include "dns_communications.h"
#include "dns_protocol.h"
#include "lab_config.h"

#include <errno.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <libnet.h>
#include <netinet/in.h>
#include <stdint.h>

/**
 * Return monotonic time in milliseconds, or -1 on failure.
 */
int64_t monotonic_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/**
 * Build and send a DNS question over a connected UDP socket.
 * Returns 0 on success, -1 on failure.
 */
int send_question(int fd, const char *name, uint16_t type, uint16_t id) {
    uint8_t packet[DNS_QUERY_PACKET_MAX] = {0};

    int name_length = encode_name(name, packet + DNS_HEADER_SIZE);
    if (name_length < 0) return -1;

    size_t question_offset = DNS_HEADER_SIZE + (size_t)name_length;
    size_t packet_length = question_offset + DNS_QUESTION_FIELDS_SIZE;

    write_u16(packet + DNS_ID_OFFSET, id);
    write_u16(packet + DNS_FLAGS_OFFSET, DNS_FLAG_RECURSION_DESIRED);
    write_u16(packet + DNS_QUESTION_COUNT_OFFSET, 1);

    write_u16(packet + question_offset, type);
    write_u16(packet + question_offset + DNS_QUESTION_CLASS_OFFSET, DNS_CLASS_IN);

    return send(fd, packet, packet_length, 0) == (ssize_t)packet_length ? 0 : -1;
}

/**
 * Receive the next datagram on fd, up to the deadline.
 * Does NOT filter by transaction ID.
 * Returns 0 on success, -1 on timeout or socket error.
 */
int receive_datagram(int fd, int64_t limit, uint8_t *packet, size_t capacity, size_t *length) {
    int64_t now = monotonic_ms();
    if (now < 0) return -1;

    int64_t deadline = now + TIMEOUT_MS;
    if (deadline > limit) deadline = limit;

    for (;;) {
        now = monotonic_ms();
        if (now < 0 || now >= deadline) return -1;

        struct pollfd pending = {.fd = fd, .events = POLLIN};
        int ready = poll(&pending, 1, (int)(deadline - now));

        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0 || !(pending.revents & POLLIN)) return -1;

        struct iovec buffer = {.iov_base = packet, .iov_len = capacity};
        struct msghdr message = {.msg_iov = &buffer, .msg_iovlen = 1};
        ssize_t received = recvmsg(fd, &message, 0);

        if (received < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (received < 0) return -1;
        if (received < DNS_HEADER_SIZE || (message.msg_flags & MSG_TRUNC) != 0) continue;

        *length = (size_t)received;
        return 0;
    }
}

/**
 * Receive a DNS reply with the expected transaction ID.
 * Ignore unrelated or truncated datagrams until the deadline.
 * Returns 0 on success, -1 on timeout or socket error.
 */
int receive_reply(int fd, uint16_t id, int64_t limit, uint8_t *packet, size_t capacity, size_t *length) {
    int64_t now = monotonic_ms();
    if (now < 0) return -1;

    int64_t deadline = now + TIMEOUT_MS;
    if (deadline > limit) deadline = limit;

    for (;;) {
        now = monotonic_ms();
        if (now < 0 || now >= deadline) return -1;

        struct pollfd pending = {.fd = fd, .events = POLLIN};
        int ready = poll(&pending, 1, (int)(deadline - now));

        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0 || !(pending.revents & POLLIN)) return -1;

        struct iovec buffer = {.iov_base = packet, .iov_len = capacity};
        struct msghdr message = {.msg_iov = &buffer, .msg_iovlen = 1};
        ssize_t received = recvmsg(fd, &message, 0);

        if (received < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (received < 0) return -1;
        if (received < DNS_HEADER_SIZE || (message.msg_flags & MSG_TRUNC) != 0) continue;
        if (read_u16(packet + DNS_ID_OFFSET) != id) continue;

        *length = (size_t)received;
        return 0;
    }
}

/**
 * Construct IPv4/UDP headers and transmit a DNS response using libnet.
 * Returns 0 on success, -1 on failure.
 */
int send_raw_dns_response(libnet_t *net, uint32_t src_ip, uint16_t src_port, uint32_t dst_ip, uint16_t dst_port, const uint8_t *response, size_t response_length) {
    if (net == NULL || response == NULL) return -1;
    if (src_port == 0 || dst_port == 0) return -1;
    if (response_length < DNS_HEADER_SIZE || response_length > 1472) return -1;
    if ((read_u16(response + DNS_FLAGS_OFFSET) & DNS_FLAG_RESPONSE) == 0) return -1;

    uint16_t udp_length = (uint16_t)(LIBNET_UDP_H + response_length);
    uint16_t ip_length = (uint16_t)(LIBNET_IPV4_H + udp_length);

    libnet_clear_packet(net);

    if (libnet_build_udp(src_port, dst_port, udp_length, 0, response, (uint32_t)response_length, net, 0) == -1) return -1;
    if (libnet_build_ipv4(ip_length, 0, (uint16_t)libnet_get_prand(LIBNET_PRu16), 0, 64, IPPROTO_UDP, 0, src_ip, dst_ip, NULL, 0, net, 0) == -1) return -1;

    int written = libnet_write(net);
    if (written < 0) return -1;
    return written == (int)ip_length ? 0 : -1;
}