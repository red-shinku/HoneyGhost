/**
 * @file test_corr_allocator.cc
 * @brief 令牌布局、唯一性与 corr_entry/task stack ABI 的纯单元测试。
 */
#include "kernel/include/corr_allocator.h"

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

}  // namespace

int main()
{
    try {
        verify_layout();
        verify_token();
        std::printf("PASS: corr allocator, %d checks\n", checks);
        return 0;
    }
    catch (const std::exception& error) {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        return 1;
    }
}
