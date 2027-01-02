/**
 * @file test_corr_allocator.cc
 * @brief 令牌布局、唯一性与 corr_entry/task stack ABI 的纯单元测试。
 */
#include "kernel/local_corr/include/corr_types.h"
#include "kernel/local_corr/src/corr_sequence.h"
#include "kernel/local_corr/src/corr_task_stack_types.h"

#include <array>
#include <cstdint>
#include <cstdio>
#include <stdexcept>
#include <string>

namespace {
int checks = 0;
#define REQUIRE(expression)                                                   \
    do {                                                                      \
        ++checks;                                                             \
        if (!(expression))                                                    \
            throw std::runtime_error(std::string(#expression) + " at line " + \
                                     std::to_string(__LINE__));               \
    } while (false)

void verify_layout()
{
    REQUIRE(sizeof(struct hng_corr_config) == 8);
    REQUIRE(sizeof(struct corr_entry) == 56);
    REQUIRE(sizeof(struct event_corr) == 32);
    REQUIRE(sizeof(struct hng_corr_task_stack) == 136);
    REQUIRE(HNG_CORR_STACK_DEPTH == 4);
    REQUIRE(HNG_CORR_EPOCH_SHIFT == 56);
    REQUIRE(HNG_CORR_CPU_SHIFT == 48);
    REQUIRE(HNG_CORR_SEQ_MASK == 0x0000ffffffffffffULL);
}

void verify_token()
{
    const std::uint64_t a = hng_corr_make_token(0x12, 0x34, 0x5678);
    REQUIRE(a == 0x1234000000005678ULL);
    REQUIRE((a >> 56) == 0x12);
    REQUIRE(((a >> 48) & 0xff) == 0x34);
    REQUIRE((a & HNG_CORR_SEQ_MASK) == 0x5678);

    REQUIRE(hng_corr_make_token(1, 2, 3) == hng_corr_make_token(1, 2, 3));
    REQUIRE(hng_corr_make_token(1, 2, 3) != hng_corr_make_token(1, 2, 4));
    REQUIRE(hng_corr_make_token(1, 2, 3) != hng_corr_make_token(1, 3, 3));
    REQUIRE(hng_corr_make_token(1, 2, 3) != hng_corr_make_token(2, 2, 3));

    const std::uint64_t max_seq = HNG_CORR_SEQ_MASK;
    REQUIRE(hng_corr_make_token(0xff, 0xff, max_seq) == 0xffffffffffffffffULL);
    REQUIRE(hng_corr_make_token(0, 0, 0) == 0);
}

void verify_sequence_boundaries()
{
    constexpr auto max = HNG_CORR_SEQ_MASK;
    REQUIRE(hng_corr_seeded_config(0x1ab, 0x1234) == 0x1234ab);
    REQUIRE(hng_corr_seeded_config(0, max) == 0);
    REQUIRE(hng_corr_seeded_config(0, max + 1) == 0);
    REQUIRE(hng_corr_seq_token(0, 0, 0, 1) == 1);
    REQUIRE(hng_corr_seq_token(0, 255, 0, 1) == 0x00ff000000000001ULL);
    REQUIRE(hng_corr_seq_token(0, 256, 0, 1) == 0);
    REQUIRE(hng_corr_seq_token(0, 1024, 0, 1) == 0);
    REQUIRE(hng_corr_seq_token(0, 0, max, max + 1) == 0);
    REQUIRE(hng_corr_seq_token(0, 0, UINT64_MAX, 0) == 0);
    REQUIRE(hng_corr_seq_token(0, 0, 7, 7) == 0);
    REQUIRE(hng_corr_seq_token(0, 0, 7, 9) == 0);
    REQUIRE(hng_corr_seq_token(0, 0, 7, (max + 1) + 8) == 0);

    const auto config = hng_corr_seeded_config(0, max - 2);
    REQUIRE(hng_corr_seq_token(config, 0, 0, 1) == max - 1);
    REQUIRE(hng_corr_seq_token(config, 0, 1, 2) == max);
    REQUIRE(hng_corr_seq_token(config, 0, 2, 3) == 1);
    REQUIRE(hng_corr_seq_token(config, 0, max - 1, max) == max - 2);
    REQUIRE(hng_corr_seq_token(config, 0, max, max + 1) == 0);
}

struct Allocation {
    int step               = 0;
    std::uint64_t before   = 0;
    std::uint64_t reserved = 0;
    std::uint64_t token    = 0;
};

// 枚举三个调用的前读、原子增加、后读交错，包括同 CPU 重入。
void verify_interleavings(std::uint64_t config, std::uint64_t count,
                          std::array<Allocation, 3> calls = {})
{
    for (std::size_t i = 0; i < calls.size(); ++i) {
        if (calls[i].step == 3) {
            continue;
        }
        auto next       = calls;
        auto& call      = next[i];
        auto next_count = count;
        switch (call.step++) {
            case 0:
                call.before = count;
                if (!hng_corr_seq_available(0, call.before)) {
                    call.step = 3;
                }
                break;
            case 1:
                call.reserved = ++next_count;
                break;
            case 2:
                call.token = hng_corr_seq_token(config, 0, call.before, count);
                REQUIRE((call.token != 0) == (count == call.before + 1));
                if (call.token != 0) {
                    REQUIRE(call.reserved == count);
                    for (std::size_t j = 0; j < calls.size(); ++j) {
                        REQUIRE(j == i || call.token != calls[j].token);
                    }
                }
                break;
        }
        verify_interleavings(config, next_count, next);
    }
}

}  // namespace

int main()
{
    try {
        verify_layout();
        verify_token();
        verify_sequence_boundaries();
        const auto config = hng_corr_seeded_config(0, HNG_CORR_SEQ_MASK - 2);
        verify_interleavings(config, 0);
        verify_interleavings(config, HNG_CORR_SEQ_MASK - 2);
        verify_interleavings(config, HNG_CORR_SEQ_MASK - 1);
        verify_interleavings(config, HNG_CORR_SEQ_MASK);
        std::printf("PASS: corr allocator, %d checks\n", checks);
        return 0;
    }
    catch (const std::exception& error) {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        return 1;
    }
}
