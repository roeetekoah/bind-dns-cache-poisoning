#define _POSIX_C_SOURCE 200809L
#define main test_attacker_client_entrypoint
#include "../attacker_client.c"
#undef main

int main(void) {
    if (setenv("TARGET_ZONE", "archive", 1) != 0 || setenv("TARGET_LABEL", "portal", 1) != 0) return 1;
    LabContext ctx = {0};
    if (initialize_target_names(&ctx) != 0) return 1;
    if (strcmp(ctx.zone, "archive.cybercourse.example.com") != 0 || strcmp(ctx.target, "portal.archive.cybercourse.example.com") != 0) return 1;
    if (setenv("TARGET_LABEL", "bad.dot", 1) != 0) return 1;
    if (initialize_target_names(&ctx) == 0) return 1;
    puts("target_client: PASS (alternate labels; invalid label rejected)");
    return 0;
}
