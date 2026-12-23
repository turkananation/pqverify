/* C ABI smoke test: layout assertions and a full engine round trip. */
#include "pqverify.h"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

_Static_assert(sizeof(pqverify_error_t) == 8, "error size");
_Static_assert(_Alignof(pqverify_error_t) == 4, "error alignment");
_Static_assert(offsetof(pqverify_error_t, code) == 0, "error code offset");
_Static_assert(offsetof(pqverify_error_t, detail) == 4, "error detail offset");

_Static_assert(sizeof(pqverify_checkpoint_t) == 40, "checkpoint size");
_Static_assert(offsetof(pqverify_checkpoint_t, stage) == 0, "stage offset");
_Static_assert(offsetof(pqverify_checkpoint_t, reserved0) == 2, "reserved offset");
_Static_assert(offsetof(pqverify_checkpoint_t, sequence) == 4, "sequence offset");
_Static_assert(offsetof(pqverify_checkpoint_t, digest) == 8, "digest offset");

_Static_assert(sizeof(pqverify_summary_t) == 120, "summary size");
_Static_assert(offsetof(pqverify_summary_t, mismatch_index) == 8, "mismatch index offset");
_Static_assert(offsetof(pqverify_summary_t, expected_digest) == 24, "expected digest offset");
_Static_assert(offsetof(pqverify_summary_t, observed_digest) == 56, "observed digest offset");
_Static_assert(offsetof(pqverify_summary_t, transcript_digest) == 88, "transcript digest offset");

_Static_assert(sizeof(pqverify_trace_record_t) == 44, "trace record size");
_Static_assert(_Alignof(pqverify_trace_record_t) == 4, "trace record alignment");
_Static_assert(offsetof(pqverify_trace_record_t, stage) == 0, "trace stage offset");
_Static_assert(offsetof(pqverify_trace_record_t, sequence) == 4, "trace sequence offset");
_Static_assert(offsetof(pqverify_trace_record_t, kind) == 8, "trace kind offset");
_Static_assert(offsetof(pqverify_trace_record_t, digest) == 12, "trace digest offset");

_Static_assert(sizeof(pqverify_trace_state_t) == 48, "trace state size");
_Static_assert(offsetof(pqverify_trace_state_t, mismatch_index) == 8, "state index offset");
_Static_assert(offsetof(pqverify_trace_state_t, pending) == 12, "state pending offset");
_Static_assert(offsetof(pqverify_trace_state_t, transcript_digest) == 16, "state transcript offset");

static pqverify_checkpoint_t make_checkpoint(uint16_t stage, uint32_t sequence, uint8_t fill) {
    pqverify_checkpoint_t checkpoint;
    memset(&checkpoint, 0, sizeof(checkpoint));
    checkpoint.stage = stage;
    checkpoint.reserved0 = 0;
    checkpoint.sequence = sequence;
    memset(checkpoint.digest, fill, sizeof(checkpoint.digest));
    return checkpoint;
}

int main(void) {
    static const uint8_t sha3_abc[32] = {
        0x3A, 0x98, 0x5D, 0xA7, 0x4F, 0xE2, 0x25, 0xB2, 0x04, 0x5C, 0x17, 0x2D, 0x6B, 0xD3,
        0x90, 0xBD, 0x85, 0x5F, 0x08, 0x6E, 0x3E, 0x9D, 0x52, 0x5B, 0x46, 0xBF, 0xE2, 0x45,
        0x11, 0x43, 0x15, 0x32,
    };

    assert(pqverify_abi_version() == 1);

    uint8_t digest[32] = {0};
    pqverify_error_t error = {0};
    assert(pqverify_sha3_256((const uint8_t *)"abc", 3, digest, &error) == PQVERIFY_STATUS_OK);
    assert(error.code == PQVERIFY_STATUS_OK);
    assert(memcmp(digest, sha3_abc, sizeof(sha3_abc)) == 0);

    pqverify_engine_t *engine = NULL;
    assert(pqverify_engine_create(&engine, &error) == PQVERIFY_STATUS_OK);
    assert(engine != NULL);

    pqverify_checkpoint_t boot = make_checkpoint(1, 0, 0x11);
    pqverify_checkpoint_t expected = make_checkpoint(2, 1, 0x22);
    pqverify_checkpoint_t observed = make_checkpoint(2, 1, 0x33);
    uint32_t outcome = UINT32_MAX;

    assert(pqverify_engine_push(engine, &boot, &boot, &outcome, &error) == PQVERIFY_STATUS_OK);
    assert(outcome == PQVERIFY_OUTCOME_MATCH);
    assert(pqverify_engine_push(engine, &expected, &observed, &outcome, &error) ==
           PQVERIFY_STATUS_OK);
    assert(outcome == PQVERIFY_OUTCOME_DIGEST);

    pqverify_summary_t summary = {0};
    assert(pqverify_engine_finish(engine, &summary, &error) == PQVERIFY_STATUS_OK);
    assert(summary.pair_count == 2);
    assert(summary.has_mismatch == 1);
    assert(summary.mismatch_kind == PQVERIFY_MISMATCH_DIGEST);
    assert(summary.mismatch_index == 1);
    assert(summary.expected_digest[0] == 0x22);
    assert(summary.observed_digest[0] == 0x33);

    assert(pqverify_engine_push(engine, &boot, &boot, &outcome, &error) ==
           PQVERIFY_STATUS_INVALID_STATE);
    assert(error.code == PQVERIFY_STATUS_INVALID_STATE);

    assert(pqverify_engine_reset(engine, &error) == PQVERIFY_STATUS_OK);
    assert(pqverify_engine_finish(engine, &summary, &error) == PQVERIFY_STATUS_OK);
    assert(summary.pair_count == 0);
    assert(summary.has_mismatch == 0);

    assert(pqverify_sha3_256((const uint8_t *)"abc", 3, NULL, &error) ==
           PQVERIFY_STATUS_INVALID_ARGUMENT);
    assert(error.code == PQVERIFY_STATUS_INVALID_ARGUMENT);

    static const char golden_line[] =
        "0002 00000001 07 "
        "2222222222222222222222222222222222222222222222222222222222222222";
    pqverify_trace_record_t golden = {0};
    golden.stage = 2;
    golden.sequence = 1;
    golden.kind = 7;
    memset(golden.digest, 0x22, sizeof(golden.digest));
    pqverify_trace_record_t observed_record = golden;
    memset(observed_record.digest, 0x33, sizeof(observed_record.digest));

    pqverify_trace_state_t state = {0};
    assert(pqverify_engine_reset(engine, &error) == PQVERIFY_STATUS_OK);
    assert(pqverify_engine_push_trace_record(engine, &golden, &state, &error) ==
           PQVERIFY_STATUS_OK);
    assert(state.pending == 1);
    assert(state.pair_count == 0);
    assert(state.has_mismatch == 0);
    assert(pqverify_engine_push_trace_record(engine, &observed_record, &state, &error) ==
           PQVERIFY_STATUS_OK);
    assert(state.pending == 0);
    assert(state.pair_count == 1);
    assert(state.has_mismatch == 1);
    assert(state.mismatch_kind == PQVERIFY_MISMATCH_DIGEST);
    assert(state.mismatch_index == 0);

    /* A later matching pair keeps the latched first mismatch. */
    assert(pqverify_engine_push_trace_line(engine, golden_line, &state, &error) ==
           PQVERIFY_STATUS_OK);
    assert(pqverify_engine_push_trace_line(engine, golden_line, &state, &error) ==
           PQVERIFY_STATUS_OK);
    assert(state.pair_count == 2);
    assert(state.has_mismatch == 1);
    assert(state.mismatch_index == 0);

    assert(pqverify_engine_push_trace_line(engine, "bogus", &state, &error) ==
           PQVERIFY_STATUS_INVALID_ARGUMENT);
    assert(pqverify_engine_push_trace_line(engine, NULL, &state, &error) ==
           PQVERIFY_STATUS_INVALID_ARGUMENT);
    assert(pqverify_engine_push_trace_record(engine, NULL, &state, &error) ==
           PQVERIFY_STATUS_INVALID_ARGUMENT);
    assert(pqverify_engine_push_trace_record(engine, &golden, NULL, &error) ==
           PQVERIFY_STATUS_INVALID_ARGUMENT);

    /* An incomplete lockstep pair is rejected by finish. */
    assert(pqverify_engine_push_trace_record(engine, &golden, &state, &error) ==
           PQVERIFY_STATUS_OK);
    assert(state.pending == 1);
    assert(pqverify_engine_finish(engine, &summary, &error) ==
           PQVERIFY_STATUS_INVALID_STATE);
    assert(pqverify_engine_reset(engine, &error) == PQVERIFY_STATUS_OK);

    pqverify_engine_destroy(engine);
    puts("pqverify C smoke: ok");
    return 0;
}
