/**
 * @file abi_assert.h
 * @brief 跨语言 ABI 编译期断言：C 走 _Static_assert，C++ 走 static_assert。
 * @note 不依赖标准头：clang 的 <stddef.h> 会 typedef wchar_t，与 vmlinux.h 的
 *       u16 wchar_t 冲突；偏移断言请用 __builtin_offsetof。
 */
#ifndef HNG_ABI_ASSERT_H_
#define HNG_ABI_ASSERT_H_

/**
 * @brief 按语言选择编译期断言宏。
 * @param[in] cond 必须为真的常量表达式。
 * @param[in] msg 断言失败时的诊断信息。
 */
#ifdef __cplusplus
#define HNG_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define HNG_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

#endif  // HNG_ABI_ASSERT_H_
