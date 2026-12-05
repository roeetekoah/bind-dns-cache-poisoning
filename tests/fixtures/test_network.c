#define _POSIX_C_SOURCE 200809L
#include "../dns_communications.h"
#include "../dns_protocol.h"
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
    int receiver = socket(AF_INET, SOCK_DGRAM, 0);
    int sender = socket(AF_INET, SOCK_DGRAM, 0);
    if (receiver < 0 || sender < 0) return 1;
    struct sockaddr_in endpoint = {0};
    endpoint.sin_family = AF_INET;
    endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    endpoint.sin_port = 0;
    if (bind(receiver, (const struct sockaddr *)&endpoint, sizeof endpoint) != 0) return 1;
    socklen_t addrlen = sizeof endpoint;
    if (getsockname(receiver, (struct sockaddr *)&endpoint, &addrlen) != 0) return 1;
    uint8_t response[12] = {0};
    write_u16(response, UINT16_C(0x1111));
    if (sendto(sender, response, sizeof response, 0, (const struct sockaddr *)&endpoint, sizeof endpoint) != (ssize_t)sizeof response) return 1;
    const uint8_t short_response[2] = {0x22, 0x22};
    if (sendto(sender, short_response, sizeof short_response, 0, (const struct sockaddr *)&endpoint, sizeof endpoint) != (ssize_t)sizeof short_response) return 1;
    write_u16(response, UINT16_C(0x2222));
    if (sendto(sender, response, sizeof response, 0, (const struct sockaddr *)&endpoint, sizeof endpoint) != (ssize_t)sizeof response) return 1;
    uint8_t got[128]; size_t length = 0;
    if (receive_reply(receiver, UINT16_C(0x2222), monotonic_ms() + 800, got, sizeof got, &length) != 0) {
        fprintf(stderr, "FAIL out-of-order/short UDP replies\n"); return 1;
    }
    if (length != 12 || read_u16(got) != UINT16_C(0x2222)) {
        fprintf(stderr, "FAIL incorrect reply delivered\n"); return 1;
    }
    int64_t before = monotonic_ms();
    if (receive_datagram(receiver, before + 140, got, sizeof got, &length) == 0) {
        fprintf(stderr, "FAIL empty socket unexpectedly returned a datagram\n"); return 1;
    }
    int64_t elapsed = monotonic_ms() - before;
    if (elapsed < 50 || elapsed > 1000) {
        fprintf(stderr, "FAIL timeout duration %lld ms\n", (long long)elapsed); return 1;
    }
    close(sender); close(receiver);
    printf("network_io: PASS (out-of-order reply, short datagram, timeout %lldms)\n", (long long)elapsed);
    return 0;
}
