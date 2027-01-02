/**
 * @file net_uapi.h
 * @brief 定义网络探针解析用户态 Netfilter 消息时使用的固定 ABI 消息头。
 */

#ifndef HNG_COMPAT_NET_UAPI_H_
#define HNG_COMPAT_NET_UAPI_H_

#include "kernel/compat/include/vmlinux.bpf.h"

/** @brief 用户态 Netfilter 消息头，按固定 ABI 布局解析，不参与 CO-RE 重定位。 */
struct hng_nfgenmsg {
    __u8 nfgen_family;
    __u8 version;
    __be16 res_id;
};

#endif  // HNG_COMPAT_NET_UAPI_H_
