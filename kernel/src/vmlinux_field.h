/**
 * @file vmlinux_field.h
 * @brief 该文件用于补充 vmlinux.h 中缺失的字段。
 *        对于用户态 ABI 结构，在本地使用私有类型名定义。
 * @author red_shinku
 * @date 2026.12.07
 */

struct hng_nfgenmsg {
    __u8 nfgen_family;
    __u8 version;
    __be16 res_id;
};