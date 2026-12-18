// Verilator C++ harness example for the PQVerify C ABI.
//
// In a real testbench, call pqverify_engine_push() at each captured RTL stage
// boundary with the golden and observed 32-byte checkpoint digests. This file
// is a compilable end-to-end example without requiring a Verilated model.

#include "pqverify.h"

#include <cassert>
#include <cstdint>
#include <cstring>
#include <iostream>

namespace {

pqverify_checkpoint_t make_checkpoint(std::uint16_t stage,
                                      std::uint32_t sequence,
                                      std::uint8_t fill) {
    pqverify_checkpoint_t checkpoint{};
    checkpoint.stage = stage;
    checkpoint.reserved0 = 0;
    checkpoint.sequence = sequence;
    std::memset(checkpoint.digest, fill, sizeof(checkpoint.digest));
    return checkpoint;
}

}  // namespace

int main() {
    static_assert(sizeof(pqverify_checkpoint_t) == 40, "checkpoint layout");
    static_assert(sizeof(pqverify_summary_t) == 120, "summary layout");
    assert(pqverify_abi_version() == 1);

    pqverify_error_t error{};
    pqverify_engine_t* engine = nullptr;
    assert(pqverify_engine_create(&engine, &error) == PQVERIFY_STATUS_OK);
    assert(engine != nullptr);

    // Example RTL checkpoint trace: boot matches, NTT diverges, sign matches.
    const pqverify_checkpoint_t boot = make_checkpoint(1, 0, 0x11);
    const pqverify_checkpoint_t golden_ntt = make_checkpoint(2, 1, 0x22);
    const pqverify_checkpoint_t observed_ntt = make_checkpoint(2, 1, 0x33);
    const pqverify_checkpoint_t golden_sign = make_checkpoint(3, 2, 0x44);

    std::uint32_t outcome = UINT32_MAX;
    assert(pqverify_engine_push(engine, &boot, &boot, &outcome, &error) ==
           PQVERIFY_STATUS_OK);
    assert(outcome == PQVERIFY_OUTCOME_MATCH);

    assert(pqverify_engine_push(engine, &golden_ntt, &observed_ntt, &outcome, &error) ==
           PQVERIFY_STATUS_OK);
    assert(outcome == PQVERIFY_OUTCOME_DIGEST);

    assert(pqverify_engine_push(engine, &golden_sign, &golden_sign, &outcome, &error) ==
           PQVERIFY_STATUS_OK);
    assert(outcome == PQVERIFY_OUTCOME_MATCH);

    pqverify_summary_t summary{};
    assert(pqverify_engine_finish(engine, &summary, &error) == PQVERIFY_STATUS_OK);
    assert(summary.pair_count == 3);
    assert(summary.has_mismatch == 1);
    assert(summary.mismatch_kind == PQVERIFY_MISMATCH_DIGEST);
    assert(summary.mismatch_index == 1);

    std::cout << "pqverify verilator harness example: pair_count="
              << summary.pair_count
              << " first_mismatch=" << static_cast<unsigned>(summary.mismatch_index)
              << '\n';

    pqverify_engine_destroy(engine);
    return 0;
}
