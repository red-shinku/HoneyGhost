/**
 * @file kernel_task_store.hpp
 * @brief 内核线程身份表与墓碑的存储层
 * @details
 * 持有分片实记录、墓碑表与落地计数，负责诞生、退出、comm 更新与 exec
 * 升格；不持队列与线程、不发通知，可独立单测。
 * @author red_shinku
 * @date 2026.11.02
 */

#ifndef HNG_KERNEL_TASK_STORE_HPP_
#define HNG_KERNEL_TASK_STORE_HPP_

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

#include "agent/control_plane/include/kernel_task_class.hpp"
#include "agent/control_plane/include/kernel_task_stats.hpp"
#include "agent/event_data/include/process.hpp"
#include "agent/event_data/include/process_seed.hpp"
#include "agent/util/include/tombstone_table.hpp"

/**
 * @brief 一条内核线程记录
 * @details comm 以定长缓冲保存，comm_len 为有效字节数；身份由所在 map 的
 *          键 hng::Process 给出。
 */
struct KernelTaskRecord {
    char comm[16]{};               ///< 定长 comm，未用字节为 0
    std::uint8_t comm_len = 0;     ///< comm 的有效字节数，最多 15
    KthreadClass klass = KthreadClass::UNKNOWN;  ///< 随 comm 重算
    hng::Process creator{};        ///< 创建者；未知时为 (0, 0)
    std::uint64_t first_seen_ns = 0;  ///< 首次登记时刻
    std::uint64_t last_seen_ns  = 0;  ///< 最近一次诞生或刷新时刻
};

/// @brief 内核线程存储层接收的墓碑与时钟配置
/// @details 默认值可直接运行；测试通过覆盖参数注入假时钟与小容量、短寿命。
struct KernelTaskStoreOptions {
    hng::TombstoneOptions tombstones;  ///< 已退出身份墓碑表
    /// 当前时间来源，必须是单调时钟
    std::function<hng::RelationTimePoint()> now = [] {
        return std::chrono::steady_clock::now();
    };
    std::size_t shards = 32;  ///< 分片数；0 按 1 处理
};

/**
 * @brief 内核线程身份表、墓碑与计数的存储层
 * @details
 * 持有按 pid 哈希分片的实记录、退出墓碑表与落地计数。写入口只由消费线程
 * 调用，一次落地对应一个写方法；查询入口可被任意线程并发调用。
 *
 * 不参与 process/context/role 归属决策；io-wq worker 与用户进程线程不进本表。
 *
 * 锁序：每个分片一把读写锁，按 pid 哈希落到对应分片；墓碑表自持一把互斥
 * 锁，是叶子锁。持分片锁时不取墓碑锁，持墓碑锁时不取分片锁；单次落地至多
 * 持一把分片锁。数据竞争只可能来自其他读者，写者之间由消费线程串行化。
 * @see KernelTaskStoreOptions, KernelTaskRecord
 */
class KernelTaskStore {
   public:
    /// @param options 墓碑表、时钟与分片数
    explicit KernelTaskStore(KernelTaskStoreOptions options = {});

    /**
     * @brief 登记诞生或刷新同身份的内核线程
     * @param id 身份 (pid, start_time)
     * @param comm 内核线程名；超过 15 字节时截断
     * @param creator 创建者；未知时传 (0, 0)
     * @return 新插入或刷新成功为 true；身份已有未过期墓碑时返回 false
     * @note 命中墓碑视为迟到重放：不插入、不刷新并计 tombstone_rejected
     * @note comm 变化时重算 class 并计 renames；creator 只在首次插入时写入
     */
    bool upsert_birth(hng::Process id, std::string_view comm,
                      hng::Process creator);

    /**
     * @brief 登记退出
     * @param id 身份
     * @return 恒为 true
     * @note 有实记录时删除，无记录时只写墓碑；两种情况均幂等
     * @note 墓碑先于返回写入；同一身份未过期的首条墓碑优先
     */
    bool remove(hng::Process id);

    /**
     * @brief 更新已登记内核线程的 comm
     * @param id 身份
     * @param comm 新的内核线程名；超过 15 字节时截断
     * @return 命中并更新为 true；未命中为 false
     * @note class 随 comm 重算；comm 实际变化时计 renames
     */
    bool update_comm(hng::Process id, std::string_view comm);

    /**
     * @brief 删除一条记录，供 exec 升格使用
     * @param id 身份
     * @return 命中时为记录的创建者；未命中为空
     * @note 只删除实记录，不写墓碑；命中时计 promoted_to_process
     */
    std::optional<hng::Process> promote_to_process(hng::Process id);

    /**
     * @brief 用一次 /proc 快照批量登记内核线程
     * @param entries 内核线程批次
     * @return 实际插入的条目数；重复身份与非法身份不计数
     * @note 不增加 births；命中墓碑的条目跳过且不写入
     * @pre 启动期调用，尚未开始消费事件
     */
    std::size_t seed(const std::vector<hng::KernelTaskSeedEntry>& entries);

    /// @brief 按身份查询记录
    /// @return 命中时为记录副本；已退出或未登记为空
    std::optional<KernelTaskRecord> lookup(hng::Process id) const;

    /// @brief 异常态与容量观测快照
    /// @note 计数为原子量；entries、tombstone_depth 与 by_class 为当前值
    hng::KernelTaskStats stats() const;

    /// @brief 按类别统计的当前存活条目数
    std::array<std::uint64_t, kthread_class_count> class_counts() const;

    /// @brief 当前存活条目数
    std::size_t size() const;

    /// @brief 当前墓碑条目数；不触发过期清理
    std::size_t tombstone_size() const;

    /// @brief 复制全部存活记录
    /// @return (身份, 记录) 列表；顺序不保证
    std::vector<std::pair<hng::Process, KernelTaskRecord>> records() const;

   private:
    /// @brief 一个分片：读写锁与身份到记录的 map
    struct Shard {
        mutable std::shared_mutex smtx;
        std::unordered_map<hng::Process, KernelTaskRecord> tasks;
    };

    /// @brief 按 pid 取分片下标
    std::size_t shard_index(std::uint32_t pid) const;

    /// @brief 当前时间；options_.now 为空时取 steady_clock
    hng::RelationTimePoint now() const;

    /// @brief 记录 id 已退出
    void add_tombstone_(hng::Process id, hng::RelationTimePoint at);

    /// @brief 清除过期墓碑
    void expire_tombstones_(hng::RelationTimePoint at);

    /// @brief 该身份是否已有未过期墓碑
    bool is_exited_(hng::Process id, hng::RelationTimePoint at) const;

    KernelTaskStoreOptions options_;
    std::vector<Shard> shards_;

    // 墓碑表与实记录是两套独立的锁；持本锁时不得做分片操作
    mutable std::mutex tombstone_mutex_;
    mutable hng::TombstoneTable<hng::Process, std::monostate> tombstones_;

    // 消费线程写、任意线程读，故为原子
    std::atomic<std::uint64_t> seeded_{0};
    std::atomic<std::uint64_t> births_{0};
    std::atomic<std::uint64_t> exits_{0};
    std::atomic<std::uint64_t> renames_{0};
    std::atomic<std::uint64_t> promoted_to_process_{0};
    std::atomic<std::uint64_t> tombstone_rejected_{0};
};

#endif  // HNG_KERNEL_TASK_STORE_HPP_
