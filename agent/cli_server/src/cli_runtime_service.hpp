/**
 * @file cli_runtime_service.hpp
 * @brief 定义 CLIRuntimeService，cli_service.proto 中 RuntimeService 的 handler
 * @author red-shinku
 * @date 2026.10.16
 */

#ifndef HNG_CLI_RUNTIME_SERVICE_HPP
#define HNG_CLI_RUNTIME_SERVICE_HPP

#include <cstddef>

#include <proto/cli_service_service.usrv.pb.hpp>

#include "agent/cli_server/include/cli_server.hpp"
#include "agent/cli_server/src/cli_stream_manager.hpp"

/**
 * @brief RuntimeService 的服务组件
 * @details handler 任务的整个生命期就是该路的消费循环：建立订阅、把事件写进响应
 * 流、退出时拆除订阅。依赖取自 CLIServer 组件。
 * @note 须登记在 CLIServer 之后：服务组件在构造期经 FindComponent 取用后者
 */
class CLIRuntimeService final : public hng::clisv::RuntimeServiceBase::Component {
   public:
    static constexpr std::string_view kName = "cli-runtime-service";

    CLIRuntimeService(const userver::components::ComponentConfig& config,
                      const userver::components::ComponentContext& context);

    /// 流式响应，传输被订阅的事件。处理过程是：
    /// 先把订阅参数转成过滤器，非法时返回 INVALID_ARGUMENT 且不占用配额；
    /// 再尝试向 CLIStreamManager 申请一条流配额，成功后构造
    /// CLIStream，并发起订阅。
    ReceiveEventResult ReceiveEvent(CallContext& context,
                                    hng::clisv::ReceiveEventRequest&& request,
                                    ReceiveEventWriter& writer) override;

    /// 获取采集、语义、引擎与 CLI 流的累计计数快照。
    GetPipelineStatsResult GetPipelineStats(
        CallContext& context,
        hng::clisv::GetPipelineStatsRequest&& request) override;

   private:
    /// 指向 CLIServer 持有的依赖集合，存活期覆盖本组件
    const CLIServerDeps& deps_;
    /// 配额与流表
    CLIStreamManager& manager_;
    /// 每流事件队列的目标容量，取自 CLIServer 的静态配置
    const std::size_t queue_capacity_;
};

#endif  // HNG_CLI_RUNTIME_SERVICE_HPP
