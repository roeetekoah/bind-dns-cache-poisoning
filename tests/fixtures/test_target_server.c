#define _POSIX_C_SOURCE 200809L
#define main test_attacker_server_entrypoint
#include "../attacker_server.c"
#undef main

int main(void) {
    if (setenv("TARGET_ZONE", "archive", 1) != 0 || setenv("TARGET_LABEL", "portal", 1) != 0) return 1;
    if (load_target_name() != 0) return 1;
    if (strcmp(g_target_name, "portal.archive.cybercourse.example.com") != 0) return 1;
    if (setenv("TARGET_ZONE", "OTHERZONE", 1) != 0 || setenv("TARGET_LABEL", "HOST2", 1) != 0) return 1;
    if (load_target_name() != 0) return 1;
    if (strcmp(g_target_name, "host2.otherzone.cybercourse.example.com") != 0) return 1;
    puts("target_server: PASS (alternate labels and case normalization)");
    return 0;
}
