#include <pcap/pcap.h>
#include <stdio.h>

/** Open a capture handle for outgoing DNS response traffic. */
pcap_t *open_dns_capture(const char *interface) {
    if (!interface) return NULL;

    char error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = pcap_open_live(interface, 65535, 0, 1000, error);

    if (!capture) {
        fprintf(stderr, "pcap_open_live: %s\n", error);
        return NULL;
    }

    struct bpf_program filter;

    if (pcap_compile(capture, &filter, "udp and src port 53", 1, PCAP_NETMASK_UNKNOWN) != 0) {
        fprintf(stderr, "pcap_compile: %s\n", pcap_geterr(capture));
        pcap_close(capture);
        return NULL;
    }

    int result = pcap_setfilter(capture, &filter);
    pcap_freecode(&filter);

    if (result != 0) {
        fprintf(stderr, "pcap_setfilter: %s\n", pcap_geterr(capture));
        pcap_close(capture);
        return NULL;
    }

    return capture;
}
