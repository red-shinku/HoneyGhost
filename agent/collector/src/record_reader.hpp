/**
 * @file record_reader.hpp
 * @brief 采集线共用的 ringbuf 记录校验与按值复制。
 * @author red_shinku
 * @date 2026.12.04
 */
#ifndef HNG_COLLECTOR_SRC_RECORD_READER_HPP_
#define HNG_COLLECTOR_SRC_RECORD_READER_HPP_

#include "agent/collector/src/collector.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>
#include <utility>

namespace hng::detail {

/**
 * @brief 校验一条 ringbuf 记录并按值复制到零初始化的本地记录。
 * @param data ringbuf 记录起始地址。
 * @param data_sz ringbuf 给出的记录字节数。
 * @param expected 本采集线所属的事件 TYPE。
 * @param[out] out 成功时写入的本地记录；失败时保持原值。
 * @return 记录头完整、TYPE 相符、SUBTYPE 已知且长度精确匹配时为 true。
 * @note 只复制记录长度内的字节，剩余字节保持零初始化，不保留 ringbuf 指针。
 * @note 长度表由 RecordSize(type, subtype) 给出，与内核预留同源。
 * @see hng::detail::RecordSize
 */
template <class Record>
bool CopyRecord(const void* data, std::size_t data_sz, hng::EventType expected,
                Record& out) noexcept
{
    static_assert(std::is_trivially_copyable_v<Record>,
                  "record must be copied by value");
    using Head = std::remove_reference_t<decltype(std::declval<Record&>().hdr)>;
    static_assert(std::is_trivially_copyable_v<Head>,
                  "record head must be copied by value");

    if (data == nullptr || data_sz < sizeof(Head)) {
        return false;
    }
    Head head{};
    std::memcpy(&head, data, sizeof(head));
    if (head.head.type != static_cast<uint32_t>(expected)) {
        return false;
    }
    const std::size_t record_size = RecordSize(expected, head.subtype);
    if (record_size == 0 || data_sz != record_size ||
        record_size > sizeof(Record)) {
        return false;
    }
    out = Record{};
    std::memcpy(&out, data, record_size);
    return true;
}

}  // namespace hng::detail

#endif  // HNG_COLLECTOR_SRC_RECORD_READER_HPP_
