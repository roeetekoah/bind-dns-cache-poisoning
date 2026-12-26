#ifndef PRNG_ANALYSIS_H
#define PRNG_ANALYSIS_H

#include <stdint.h>
#include <stddef.h>

#define XOSHIRO_STATE_WORDS 4
#define MAX_SKIPS 20u
#define MAX_SYNC_CANDIDATES ((MAX_SKIPS + 1u) * (MAX_SKIPS + 1u))

typedef enum {
    SYNC_FOUND,
    SYNC_NOT_FOUND,
    SYNC_AMBIGUOUS,
    SYNC_TOO_MANY_CANDIDATES,
    SYNC_INVALID_ARGUMENT,
    SYNC_OBSERVATION_FAILED,
    SYNC_RECOVERY_FAILED,
    SYNC_TIMEOUT
} SyncStatus;

typedef struct {
    uint32_t states[MAX_SYNC_CANDIDATES][XOSHIRO_STATE_WORDS];
    size_t count;
} SyncTracker;

int decode_rrset_output(const uint8_t records[], uint32_t *recovered);

uint32_t xoshiro_next(uint32_t state[XOSHIRO_STATE_WORDS]);
void recover_xoshiro(const uint32_t outputs[XOSHIRO_STATE_WORDS], uint32_t state[XOSHIRO_STATE_WORDS]);

void sync_tracker_init(SyncTracker *tracker, const uint32_t state[XOSHIRO_STATE_WORDS]);
SyncStatus synchronize(SyncTracker *tracker, uint32_t observed_output);

#endif
