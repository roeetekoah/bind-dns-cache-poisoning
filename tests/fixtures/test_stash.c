#define _POSIX_C_SOURCE 200809L
/* Expose the actual static client receive_reply_for() to an isolated loopback test. */
#define main test_attacker_client_entrypoint
#include "../attacker_client.c"
#undef main

int main(void) {
    int receiver = socket(AF_INET, SOCK_DGRAM, 0);
    int sender = socket(AF_INET, SOCK_DGRAM, 0);
    if (receiver < 0 || sender < 0) return 1;
    struct sockaddr_in recv_addr = {0};
    recv_addr.sin_family = AF_INET; recv_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); recv_addr.sin_port = 0;
    if (bind(receiver, (const struct sockaddr *)&recv_addr, sizeof recv_addr) != 0) return 1;
    socklen_t length = sizeof recv_addr;
    if (getsockname(receiver, (struct sockaddr *)&recv_addr, &length) != 0) return 1;
    uint8_t packet[DNS_HEADER_SIZE] = {0};
    write_u16(packet + DNS_ID_OFFSET, UINT16_C(0x3456));
    if (sendto(sender, packet, sizeof packet, 0, (const struct sockaddr *)&recv_addr, sizeof recv_addr) != (ssize_t)sizeof packet) return 1;
    write_u16(packet + DNS_ID_OFFSET, UINT16_C(0x1234));
    if (sendto(sender, packet, sizeof packet, 0, (const struct sockaddr *)&recv_addr, sizeof recv_addr) != (ssize_t)sizeof packet) return 1;
    LabContext ctx = {.fd = receiver, .deadline = monotonic_ms() + 1500};
    uint8_t result[PACKET_CAP]; size_t size = 0;
    if (receive_reply_for(&ctx, UINT16_C(0x1234), result, sizeof result, &size) != 0 || read_u16(result) != UINT16_C(0x1234)) {
        fprintf(stderr, "FAIL requested reply when unrelated reply arrived first\n"); return 1;
    }
    if (receive_reply_for(&ctx, UINT16_C(0x3456), result, sizeof result, &size) != 0 || read_u16(result) != UINT16_C(0x3456)) {
        fprintf(stderr, "FAIL previously stashed reply\n"); return 1;
    }
    for (size_t i = 0; i < 2; i++) {
        if (ctx.replies.stash[i].valid) { fprintf(stderr, "FAIL stash not emptied\n"); return 1; }
    }
    close(sender); close(receiver);
    puts("client_stash: PASS (foreign ID saved and later retrieved)");
    return 0;
}
