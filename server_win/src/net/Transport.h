#pragma once

#include "core/Protocol.h"
#include "session/Session.h"

#include <cstdint>
#include <functional>
#include <memory>

namespace svpn {

// 收到完整一帧（已通过头部校验，未解密）后的回调。
// 注意：payload 指向底层接收缓冲，回调返回后立即失效，需要保留必须自己拷。
using FrameHandler = std::function<void(const std::shared_ptr<Session>&,
                                        const TunnelHeader&,
                                        const uint8_t* payload,
                                        size_t payload_len)>;

// 完成端口上的 socket 归属标识（key 随完成事件返回）
enum CompletionKey : ULONG_PTR {
    kKeyUdp = 1,
    kKeyTcpListen = 2,
    kKeyTcpConn = 3,
};

} // namespace svpn
