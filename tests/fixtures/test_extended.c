/* Offline deterministic robustness tests of the original PRNG and shuffle functions. */
#include "../prng_analysis.h"
#include "../lab_config.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void shuffle(uint32_t random, uint8_t result[RRSET_COUNT]) {
    for (size_t i = 0; i < RRSET_COUNT; i++) result[i] = (uint8_t)(i + 1);
    for (size_t i = 0; i < RRSET_COUNT; i++) {
        size_t j = i + (size_t)(random % (uint32_t)(RRSET_COUNT - i));
        uint8_t tmp = result[i]; result[i] = result[j]; result[j] = tmp;
    }
}

int main(void) {
    uint32_t seed = UINT32_C(0x12345678);
    unsigned tests = 0;
    for (unsigned k = 0; k < 1024; k++) {
        uint32_t initial[4];
        for (size_t i = 0; i < 4; i++) { seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5; initial[i] = seed; }
        uint32_t original[4]; memcpy(original, initial, sizeof original);
        uint32_t outputs[4];
        for (size_t i = 0; i < 4; i++) outputs[i] = xoshiro_next(original);
        uint32_t recovered[4]; recover_xoshiro(outputs, recovered);
        for (size_t i = 0; i < 4; i++) {
            if (xoshiro_next(recovered) != outputs[i]) { fprintf(stderr, "FAIL recover seed=%u index=%zu\n", k, i); return 1; }
            tests++;
        }
        uint8_t records[RRSET_COUNT]; shuffle(seed, records);
        uint32_t decoded;
        if (decode_rrset_output(records, &decoded) != 0 || decoded != seed) { fprintf(stderr, "FAIL decode seed=%u\n", k); return 1; }
        tests++;
        const unsigned skips[] = {0u, 1u, 3u, 7u, MAX_SKIPS};
        for (size_t index = 0; index < sizeof skips / sizeof skips[0]; index++) {
            uint32_t projected[4]; memcpy(projected, original, sizeof projected);
            /* original is state AFTER the first four outputs. */
            uint32_t next_output = 0;
            for (unsigned i = 0; i <= skips[index]; i++) next_output = xoshiro_next(projected);
            SyncTracker tracker; sync_tracker_init(&tracker, original);
            SyncStatus status = synchronize(&tracker, next_output);
            if (status != SYNC_FOUND || tracker.count != 1 || memcmp(projected, tracker.states[0], sizeof projected) != 0) {
                fprintf(stderr, "FAIL synchronize seed=%u skip=%u status=%d\n", k, skips[index], (int)status); return 1;
            }
            tests++;
        }
        uint32_t beyond[4]; memcpy(beyond, original, sizeof beyond);
        uint32_t output = 0;
        for (unsigned i = 0; i <= MAX_SKIPS + 1u; i++) output = xoshiro_next(beyond);
        SyncTracker tracker; sync_tracker_init(&tracker, original);
        SyncStatus status = synchronize(&tracker, output);
        if (status != SYNC_NOT_FOUND || tracker.count != 1 || memcmp(tracker.states[0], original, sizeof original) != 0) {
            fprintf(stderr, "FAIL sync beyond search window seed=%u status=%d\n", k, (int)status); return 1;
        }
        tests++;
    }
    uint8_t bad[RRSET_COUNT];
    for (size_t i = 0; i < RRSET_COUNT; i++) bad[i] = (uint8_t)(i + 1);
    bad[3] = bad[2];
    uint32_t dummy = 0;
    if (decode_rrset_output(bad, &dummy) == 0) { fprintf(stderr, "FAIL accepted duplicate RRset member\n"); return 1; }
    tests++;
    printf("extended_prng: PASS (%u checks)\n", tests);
    return 0;
}
