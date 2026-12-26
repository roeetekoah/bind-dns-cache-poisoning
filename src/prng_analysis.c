#include "prng_analysis.h"
#include "lab_config.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>


/**
 * Combine two modular congruences into a single solution.
 * Updates solution and period on success; returns -1 on failure.
 */
static int combine_congruence(uint64_t *solution, uint64_t *period, uint32_t remainder, uint32_t modulus) {
    if (modulus == 0 || *period == 0 || remainder >= modulus) return -1;

    uint64_t gcd = *period;
    uint64_t divisor = modulus;

    while (divisor != 0) {
        uint64_t temp = gcd % divisor;
        gcd = divisor;
        divisor = temp;
    }

    if (*solution % gcd != remainder % gcd) return -1;

    uint64_t choices = modulus / gcd;
    if (*period > UINT64_MAX / choices) return -1;

    uint64_t new_period = *period * choices;
    uint64_t base = *solution % *period;

    for (uint64_t k = 0; k < choices; k++) {
        uint64_t candidate = base + *period * k;

        if (candidate % modulus == remainder) {
            *solution = candidate;
            *period = new_period;
            return 0;
        }
    }

    return -1;
}

/** Verify that a value reproduces the observed permutation. */
static bool shuffle_matches(const uint8_t observed[RRSET_COUNT], uint32_t value) {
    uint8_t working[RRSET_COUNT];

    for (size_t i = 0; i < RRSET_COUNT; i++) {
        working[i] = (uint8_t)(i + 1);
    }

    for (size_t i = 0; i < RRSET_COUNT; i++) {
        size_t j = i + value % (RRSET_COUNT - i);

        uint8_t temp = working[i];
        working[i] = working[j];
        working[j] = temp;
    }

    return memcmp(working, observed, RRSET_COUNT) == 0;
}

/**
 * Recover a candidate from an observed record permutation.
 * Returns 0 on success, -1 if reconstruction or verification fails.
 */
int decode_rrset_output(const uint8_t *records, uint32_t *recovered) {
    uint8_t working[RRSET_COUNT];
    uint64_t candidate = 0;
    uint64_t period = 1;

    for (size_t i = 0; i < RRSET_COUNT; i++) {
        working[i] = (uint8_t)(i + 1);
    }

    for (size_t i = 0; i < RRSET_COUNT; i++) {
        size_t j = i;

        while (j < RRSET_COUNT && working[j] != records[i]) {
            j++;
        }

        if (j == RRSET_COUNT) return -1;

        uint32_t remainder = (uint32_t)(j - i);
        uint32_t modulus = (uint32_t)(RRSET_COUNT - i);
        if (combine_congruence(&candidate, &period, remainder, modulus) != 0) return -1;

        uint8_t temp = working[i];
        working[i] = working[j];
        working[j] = temp;
    }

    if (period <= UINT32_MAX || candidate > UINT32_MAX) return -1;
    if (!shuffle_matches(records, (uint32_t)candidate)) return -1;

    *recovered = (uint32_t)candidate;
    return 0;
}

/** Rotate a 32-bit integer left by 1-31 bits. */
static uint32_t rol32(uint32_t value, unsigned bits) {
    return (value << bits) | (value >> (32u - bits));
}

/** Rotate a 32-bit integer right by 1-31 bits. */
static uint32_t ror32(uint32_t value, unsigned bits) {
    return (value >> bits) | (value << (32u - bits));
}

/**
 * Generate the next 32-bit output and advance the generator state.
 * Modifies the four state words in place.
 */
uint32_t xoshiro_next(uint32_t state[4]) {
    uint32_t result = rol32(state[0] * UINT32_C(5), 7) * UINT32_C(9);
    uint32_t shifted = state[1] << 9;

    state[2] ^= state[0];
    state[3] ^= state[1];
    state[1] ^= state[2];
    state[0] ^= state[3];
    state[2] ^= shifted;
    state[3] = rol32(state[3], 11);

    return result;
}


/**
 * Reconstruct the four-word generator state from four consecutive outputs.
 * Assumes the output function uses state[0].
 */
void recover_xoshiro(const uint32_t outputs[XOSHIRO_STATE_WORDS], uint32_t state[XOSHIRO_STATE_WORDS]) {
    uint32_t first_words[XOSHIRO_STATE_WORDS];

    // Invert the output multiplication and rotation
    for (size_t i = 0; i < XOSHIRO_STATE_WORDS; i++) {
        first_words[i] = ror32(outputs[i] * UINT32_C(0x38e38e39), 7) * UINT32_C(0xcccccccd);
    }

    // Reconstruct the initial state from consecutive transitions
    uint32_t b_xor_d = first_words[0] ^ first_words[1];
    uint32_t d1 = rol32(b_xor_d, 11);
    uint32_t b1 = first_words[1] ^ first_words[2] ^ d1;

    uint32_t b_xor_c = first_words[0] ^ b1;
    uint32_t d2 = rol32(d1 ^ b1, 11);
    uint32_t b2 = first_words[2] ^ first_words[3] ^ d2;
    uint32_t c1 = first_words[1] ^ b1 ^ b2;

    // Invert b ^ (b << 9)
    uint32_t b0 = c1 ^ first_words[0] ^ b_xor_c;
    b0 ^= b0 << 9;
    b0 ^= b0 << 18;

    state[0] = first_words[0];
    state[1] = b0;
    state[2] = b0 ^ b_xor_c;
    state[3] = b0 ^ b_xor_d;
}


/** Initialize the candidate tracker with a single known state. */
void sync_tracker_init(SyncTracker *tracker, const uint32_t state[XOSHIRO_STATE_WORDS]) {
    tracker->count = 1;
    memcpy(tracker->states[0], state, sizeof(tracker->states[0]));
}

/** Check whether a state is already present among the candidates. */
static bool sync_contains_state(const SyncTracker *tracker, const uint32_t state[XOSHIRO_STATE_WORDS]) {
    for (size_t i = 0; i < tracker->count; i++) {
        if (memcmp(tracker->states[i], state, sizeof(tracker->states[i])) == 0) return true;
    }

    return false;
}

/**
 * Match an observation against all candidate states.
 * Each candidate may advance by 1 to MAX_SKIPS + 1 outputs.
 * Successful matches retain the state AFTER the matching output.
 * The tracker is unchanged on failure.
 */
SyncStatus synchronize(SyncTracker *tracker, uint32_t observed_output) {
    if (tracker == NULL || tracker->count == 0 || tracker->count > MAX_SYNC_CANDIDATES) return SYNC_INVALID_ARGUMENT;

    SyncTracker matches = {.count = 0};

    for (size_t i = 0; i < tracker->count; i++) {
        uint32_t candidate[XOSHIRO_STATE_WORDS];
        memcpy(candidate, tracker->states[i], sizeof(candidate));

        for (size_t skipped = 0; skipped <= MAX_SKIPS; skipped++) {
            uint32_t predicted_output = xoshiro_next(candidate);

            if (predicted_output == observed_output && !sync_contains_state(&matches, candidate)) {
                if (matches.count == MAX_SYNC_CANDIDATES) return SYNC_TOO_MANY_CANDIDATES;

                memcpy(matches.states[matches.count], candidate, sizeof(candidate));
                matches.count++;
            }
        }
    }

    if (matches.count == 0) return SYNC_NOT_FOUND;

    *tracker = matches;
    return tracker->count == 1 ? SYNC_FOUND : SYNC_AMBIGUOUS;
}